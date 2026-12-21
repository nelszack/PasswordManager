package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Storage layout v4 (docs/sync-deltas.md). A vault directory holds:
//
//	<version>.vault   a full snapshot: exactly the client's bytes
//	<version>.delta   a delta record: exactly the client's bytes
//	head              "pm-sync head v2\n<record file>\n<write-key hash>\n"
//	blobs/<blob id>   attachment blobs (blobs.go)
//
// A record's version is the SHA-256 of its bytes, so a name proves its
// content (startup rehashes the current chain) and needs no server header.
// The chain is the head record and, for a delta, the records its
// authenticated cleartext header names: clients chain records by the same
// versions the server assigns, so the server checks every link itself.
//
// Commit order: stage and fsync the record, rename it into the vault
// directory, write and fsync a new head file, rename it over head, then
// fsync the vault directory before acknowledging. The head file carries the
// vault's write-key hash, so replacing the head and the write key (a
// data-key rotation) is one atomic rename.

const (
	// syncFeature is the protocol a client requests with syncAccept (and
	// /v1/health reports).
	syncFeature  = "sync-v2"
	syncAccept   = "PM-Sync-Accept"
	formatHeader = "PM-Sync-Format"
	// maxChain bounds the deltas after one anchor; a client compacts earlier.
	maxChain = 64
	// maxDelta bounds one delta body; the chain is also bounded by its anchor.
	maxDelta = 16 << 20
	// maxDeltaBlobs bounds the blob references one delta may declare.
	maxDeltaBlobs = 1024
	headMagic     = "pm-sync head v2"
	maxHeadFile   = 256
)

// The client's delta header (crates/pm-core/src/vault/sync_delta.rs), all
// of it AEAD associated data: "PMSD" ‖ format ‖ 0 0 0 ‖ vault ID[16] ‖
// seq: u32 BE ‖ anchor version[32] ‖ previous version[32] ‖ blob count:
// u16 BE ‖ blob IDs[32 each] ‖ nonce[24] ‖ ciphertext ‖ tag[16].
var deltaMagic = []byte("PMSD")

const (
	deltaFormat    = 3
	deltaFixed     = 94
	deltaSealBytes = 40
)

// recordName is a record's file name.
func recordName(version string, delta bool) string {
	if delta {
		return version + ".delta"
	}
	return version + ".vault"
}

// versionOf is the version (hex SHA-256) of record bytes.
func versionOf(b []byte) string {
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// deltaHeader is a parsed delta header.
type deltaHeader struct {
	vault  string
	seq    uint32
	anchor string
	prev   string
	blobs  []string
}

// parseDelta reads a delta header from the first bytes of a record of size
// bytes. Every count is checked against size before it is used.
func parseDelta(r io.ReaderAt, size int64) (deltaHeader, error) {
	invalid := errors.New("invalid delta record")
	if size < deltaFixed+deltaSealBytes || size > maxDelta {
		return deltaHeader{}, invalid
	}
	fixed := make([]byte, deltaFixed)
	if _, err := r.ReadAt(fixed, 0); err != nil {
		return deltaHeader{}, invalid
	}
	if !bytes.Equal(fixed[:4], deltaMagic) || fixed[4] != deltaFormat || fixed[5]|fixed[6]|fixed[7] != 0 {
		return deltaHeader{}, invalid
	}
	h := deltaHeader{
		vault:  hex.EncodeToString(fixed[8:24]),
		seq:    binary.BigEndian.Uint32(fixed[24:28]),
		anchor: hex.EncodeToString(fixed[28:60]),
		prev:   hex.EncodeToString(fixed[60:92]),
	}
	count := int64(binary.BigEndian.Uint16(fixed[92:94]))
	if h.seq == 0 || h.seq > maxChain || count > maxDeltaBlobs || deltaFixed+32*count+deltaSealBytes > size {
		return deltaHeader{}, invalid
	}
	if count > 0 {
		ids := make([]byte, 32*count)
		if _, err := r.ReadAt(ids, deltaFixed); err != nil {
			return deltaHeader{}, invalid
		}
		seen := make(map[string]bool, count)
		for i := int64(0); i < count; i++ {
			id := hex.EncodeToString(ids[32*i : 32*i+32])
			if seen[id] {
				return deltaHeader{}, invalid
			}
			seen[id] = true
			h.blobs = append(h.blobs, id)
		}
	}
	return h, nil
}

// readRecord opens a record, verifies that its bytes hash to its name and,
// for a delta, parses its header. A dangling or modified record is
// corruption, not a missing vault.
func readRecord(dir, name string) (snapshot, error) {
	version, kind, _ := strings.Cut(name, ".")
	if !validID(version, 32) || (kind != "vault" && kind != "delta") {
		return snapshot{}, errors.New("invalid record name")
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return snapshot{}, fmt.Errorf("invalid record: %v", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return snapshot{}, err
	}
	rec := snapshot{Version: version, Size: info.Size(), delta: kind == "delta"}
	limit := int64(maxVault)
	if rec.delta {
		limit = maxDelta
	}
	if !info.Mode().IsRegular() || rec.Size <= 0 || rec.Size > limit {
		return snapshot{}, errors.New("invalid record size")
	}
	digest := sha256.New()
	if n, err := copyCiphertext(digest, f); err != nil || n != rec.Size {
		return snapshot{}, errors.New("unreadable record")
	}
	if hex.EncodeToString(digest.Sum(nil)) != version {
		return snapshot{}, errors.New("record does not match its version (torn or modified)")
	}
	if rec.delta {
		h, err := parseDelta(f, rec.Size)
		if err != nil {
			return snapshot{}, err
		}
		rec.prev, rec.base, rec.seq, rec.blobs = h.prev, h.anchor, h.seq, h.blobs
		rec.vault = h.vault
	}
	return rec, nil
}

// head is a parsed head file.
type head struct {
	record   string
	writeKey [32]byte
}

func readHead(dir string) (head, error) {
	f, err := os.Open(filepath.Join(dir, "head"))
	if err != nil {
		return head{}, err // Missing (os.ErrNotExist): no committed state.
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHeadFile+1))
	if err != nil || len(b) > maxHeadFile {
		return head{}, errors.New("invalid head")
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != 4 || lines[0] != headMagic || lines[3] != "" || !validID(lines[2], 32) {
		return head{}, errors.New("invalid head")
	}
	var h head
	h.record = lines[1]
	hex.Decode(h.writeKey[:], []byte(lines[2]))
	return h, nil
}

func headBytes(record string, writeKey [32]byte) []byte {
	return []byte(headMagic + "\n" + record + "\n" + hex.EncodeToString(writeKey[:]) + "\n")
}

// chain lists a head's records, anchor first, checking every link: the
// predecessor's version, position and anchor must line up.
func chain(dir, vault string, h snapshot) ([]snapshot, error) {
	records := []snapshot{h}
	for current := h; current.delta; {
		if current.vault != vault {
			return nil, errors.New("delta belongs to another vault")
		}
		previous, err := readRecord(dir, recordName(current.prev, current.seq > 1))
		if err == nil && current.seq == 1 && current.prev != current.base {
			err = errors.New("delta chain does not start at its anchor")
		}
		if err == nil && previous.delta && (previous.seq != current.seq-1 || previous.base != current.base) {
			err = errors.New("delta chain link mismatch")
		}
		if err != nil {
			return nil, err
		}
		records = append(records, previous)
		current = previous
	}
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}
	// Cumulative delta bytes, as the delta policy counts them.
	var total uint64
	for i := range records {
		if records[i].delta {
			total += uint64(records[i].Size)
			records[i].total = total
		}
	}
	return records, nil
}

// publishHead atomically replaces the head file. The record is already
// durable; syncing the directory commits both its name and the new head. A
// failure after the rename has the same visible-but-uncertain semantics as
// atomicWrite. Never prune anything after such a failure.
func publishHead(dir, record string, writeKey [32]byte) error {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(headBytes(record, writeKey)); err == nil {
		err = syncFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := renameSnapshot(f.Name(), filepath.Join(dir, "head")); err != nil {
		return err
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("%w: %w", errNotDurable, err)
	}
	return nil
}

func acceptsSync(r *http.Request) bool {
	for _, value := range strings.Split(r.Header.Get(syncAccept), ",") {
		if strings.TrimSpace(value) == syncFeature {
			return true
		}
	}
	return false
}

// deltaRefusal explains why a delta of size bytes cannot follow the
// committed state v (empty if it can).
func deltaRefusal(v *vaultState, size int64) string {
	h := v.head()
	if h.seq+1 > maxChain {
		return "a full snapshot is required (chain is full)"
	}
	if h.total+uint64(size) > uint64(v.anchor().Size) {
		return "a full snapshot is required (deltas exceed the snapshot)"
	}
	return ""
}

// retainedDeltas lists the delta records on disk with their headers.
// Unreadable ones are returned with an error so callers can drop them.
func retainedDeltas(dir string) map[string]*deltaHeader {
	files, _ := os.ReadDir(dir)
	deltas := map[string]*deltaHeader{}
	for _, e := range files {
		if !strings.HasSuffix(e.Name(), ".delta") {
			continue
		}
		deltas[e.Name()] = nil
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
			if h, err := parseDelta(f, info.Size()); err == nil {
				deltas[e.Name()] = &h
			}
		}
		f.Close()
	}
	return deltas
}

// pruneDeltas removes delta records whose anchor snapshot no longer exists
// (pruned history, or an abandoned commit) and, when anchor is not empty,
// every delta of another chain than anchor's: deltas of a superseded chain
// are never served again, and would keep their blobs stored. Deltas of the
// current chain always have their anchor. The caller holds the vault lock
// or runs offline.
func pruneDeltas(dir, anchor string) {
	removed := false
	for name, h := range retainedDeltas(dir) {
		if h != nil && (anchor == "" || h.anchor == anchor) {
			if _, err := os.Lstat(filepath.Join(dir, h.anchor+".vault")); !errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if removeSnapshot(filepath.Join(dir, name)) == nil {
			removed = true
		}
	}
	if removed {
		_ = syncDirectory(dir)
	}
}

// serveChain answers a client that accepts sync-v2. If-None-Match names
// the version the client has: the current head answers 304; a version in the
// current chain gets only the records after it; anything else gets the
// anchor and every delta. Body: "PMC2", then per record kind (1 snapshot,
// 2 delta) ‖ version[32] ‖ length: u64 BE ‖ bytes.
//
// slot is the request's transfer admission when it already has one (a
// download that found no vault before waiting for a first commit), else
// nil: serveChain is admitted here.
func (s *server) serveChain(w http.ResponseWriter, r *http.Request, v *vaultRequest, since string, slot func()) {
	rc := http.NewResponseController(w)
	dir := filepath.Join(s.root, "vaults", v.id)
	if slot == nil {
		var status int
		if slot, status = s.admitDevice(v.device, false); slot == nil {
			refuse(w, status)
			return
		}
	}
	defer slot()
	if since == "" {
		s.fence(v.id, v.device)
	}
	// Lock while opening records, so retention cannot remove them first,
	// and serve the state current under the lock (after any commit in
	// progress).
	unlock, err := s.lockVault(r.Context(), v.id)
	if err != nil {
		lockRefused(w)
		return
	}
	defer unlock()
	state := s.state(v.id)
	h := state.head()
	w.Header().Set("ETag", `"`+h.Version+`"`)
	nameWriteKey(w, state)
	if since == h.Version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	records := state.records
	start := 0
	for i, record := range records {
		if record.Version == since {
			start = i + 1
		}
	}
	type part struct {
		record snapshot
		file   *os.File
	}
	var parts []part
	defer func() {
		for _, p := range parts {
			p.file.Close()
		}
	}()
	total := int64(4)
	for _, record := range records[start:] {
		f, err := os.Open(filepath.Join(dir, recordName(record.Version, record.delta)))
		if err != nil {
			http.Error(w, "record unavailable", 500)
			return
		}
		parts = append(parts, part{record, f})
		if info, err := f.Stat(); err != nil || info.Size() != record.Size {
			http.Error(w, "invalid record", 500)
			return
		}
		total += 1 + 32 + 8 + record.Size
	}
	// Records are immutable; open descriptors survive later pruning.
	unlock()
	w.Header().Set("Content-Type", "application/vnd.pm-sync.chain")
	w.Header().Set(formatHeader, syncFeature)
	w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
	_ = rc.SetWriteDeadline(transferDeadline(total))
	w.WriteHeader(200)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write([]byte("PMC2")); err != nil {
		return
	}
	for _, p := range parts {
		prefix := make([]byte, 0, 41)
		kind := byte(1)
		if p.record.delta {
			kind = 2
		}
		prefix = append(prefix, kind)
		version, _ := hex.DecodeString(p.record.Version)
		prefix = append(prefix, version...)
		prefix = binary.BigEndian.AppendUint64(prefix, uint64(p.record.Size))
		if _, err := w.Write(prefix); err != nil {
			return
		}
		if _, err := copyCiphertext(w, io.NewSectionReader(p.file, 0, p.record.Size)); err != nil {
			return
		}
	}
}
