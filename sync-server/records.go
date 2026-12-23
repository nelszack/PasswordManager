package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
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
// Commit order: stage the record and a new head file, fsync both at the same
// time, rename the record into the vault directory, rename the new head over
// head, then fsync the vault directory before acknowledging. Nothing is
// renamed until both files are durable, so a visible name never refers to
// torn contents, and the record's name always precedes the head that names
// it. The head file carries the vault's write-key hash, so replacing the
// head and the write key (a data-key rotation) is one atomic rename.

const (
	// syncFeature is the protocol a client requests with syncAccept (and
	// /v1/health reports).
	syncFeature  = "sync-v2"
	syncAccept   = "PM-Sync-Accept"
	formatHeader = "PM-Sync-Format"
	// maxChain bounds the deltas after one anchor; a client compacts earlier.
	maxChain = 2048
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

// readFile is what verification and cleanup read of a stored file.
type readFile interface {
	io.Reader
	io.ReaderAt
	io.Closer
	Stat() (os.FileInfo, error)
}

// openFile and readDir are os.Open and os.ReadDir for the reads that
// startup verification and pruning make; tests inject I/O errors.
var (
	openFile = func(path string) (readFile, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	readDir = os.ReadDir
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
	f, err := openFile(filepath.Join(dir, name))
	if err != nil {
		return snapshot{}, fmt.Errorf("invalid record: %w", err)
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
	if n, err := copyCiphertext(digest, f); err != nil {
		return snapshot{}, fmt.Errorf("unreadable record: %w", err)
	} else if n != rec.Size {
		return snapshot{}, errors.New("record changed size while read")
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
	f, err := openFile(filepath.Join(dir, "head"))
	if err != nil {
		return head{}, fmt.Errorf("unreadable head: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHeadFile+1))
	if err != nil {
		return head{}, fmt.Errorf("unreadable head: %w", err)
	}
	if len(b) > maxHeadFile {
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

// stageHead writes a new head file beside the one it will replace. The
// caller flushes it, publishes it with publishHead, and removes it if it
// never does.
func stageHead(dir, record string, writeKey [32]byte) (*os.File, error) {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return nil, err
	}
	if _, err = f.Write(headBytes(record, writeKey)); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

// syncTogether flushes both files at the same time (filesystems commit
// concurrent flushes together, so this takes about as long as one) and
// returns once both flushes ended.
func syncTogether(a, b *os.File) error {
	other := make(chan error, 1)
	go func() { other <- syncFile(b) }()
	err := syncFile(a)
	return errors.Join(err, <-other)
}

// publishHead atomically replaces the head file with a flushed one from
// stageHead. The record it names is durable and already renamed; syncing the
// directory commits both names. A failure after the rename has the same
// visible-but-uncertain semantics as atomicWrite. Never prune anything after
// such a failure.
func publishHead(dir, staged string) error {
	if err := renameSnapshot(staged, filepath.Join(dir, "head")); err != nil {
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

// retainedDeltas lists the delta records on disk with their headers (nil
// for a file that is not a valid delta). A record that cannot be read is
// left out, and ok is false then or when the directory cannot be listed:
// callers remove nothing they could not read.
func retainedDeltas(dir string) (deltas map[string]*deltaHeader, ok bool) {
	files, err := readDir(dir)
	if err != nil {
		return nil, false
	}
	deltas, ok = map[string]*deltaHeader{}, true
	for _, e := range files {
		if !strings.HasSuffix(e.Name(), ".delta") {
			continue
		}
		h, err := readDeltaHeader(filepath.Join(dir, e.Name()))
		switch {
		case errors.Is(err, errUnreadable):
			ok = false
		case err != nil:
			deltas[e.Name()] = nil
		default:
			deltas[e.Name()] = &h
		}
	}
	return deltas, ok
}

// errUnreadable marks a file that could not be read, as opposed to one
// read and found invalid.
var errUnreadable = errors.New("unreadable")

// readDeltaHeader parses the header of the delta record at path.
func readDeltaHeader(path string) (deltaHeader, error) {
	f, err := openFile(path)
	if err != nil {
		return deltaHeader{}, fmt.Errorf("%w: %w", errUnreadable, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return deltaHeader{}, fmt.Errorf("%w: %w", errUnreadable, err)
	}
	if !info.Mode().IsRegular() {
		return deltaHeader{}, errors.New("not a file")
	}
	r := &failedReads{r: f}
	h, err := parseDelta(r, info.Size())
	if r.err != nil {
		return deltaHeader{}, fmt.Errorf("%w: %w", errUnreadable, r.err)
	}
	return h, err
}

// failedReads records the first read error of r.
type failedReads struct {
	r   io.ReaderAt
	err error
}

func (f *failedReads) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.r.ReadAt(p, off)
	if err != nil && f.err == nil {
		f.err = err
	}
	return n, err
}

// pruneDeltas removes every delta record of a chain keep refuses, and
// those that are not valid deltas: deltas of a superseded chain are never
// served again once no download reads them, and would keep their blobs
// stored. A record of current, the verified chain, is never removed,
// whatever its file now says, and neither is one that cannot be read. The
// caller holds the vault lock or runs offline.
func pruneDeltas(dir string, current *vaultState, keep func(anchor string) bool) {
	removed := false
	chain := current.names()
	deltas, _ := retainedDeltas(dir)
	for name, h := range deltas {
		if chain[name] || (h != nil && keep(h.anchor)) {
			continue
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
		if slot, status = s.admitDevice(v.device); slot == nil {
			refuse(w, status)
			return
		}
	}
	defer slot()
	if since == "" {
		s.fence(v.id, v.device)
	}
	// Serve the state current under the lock (after any commit in
	// progress), and pin it before retention can remove its records.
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
	// A device is usually a record or two behind: search from the head.
	start := 0
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Version == since {
			start = i + 1
			break
		}
	}
	records = records[start:]
	// A missing or resized record fails the download before its headers.
	// The anchor is opened now: retention may remove it once a later
	// snapshot commits. Deltas are opened one at a time as they are sent,
	// so a long chain never holds a descriptor per record; pinning the
	// vault keeps them on disk until this download ends (pruneChains).
	total := int64(4)
	for _, record := range records {
		info, err := os.Stat(filepath.Join(dir, recordName(record.Version, record.delta)))
		if err != nil || info.Size() != record.Size {
			http.Error(w, "record unavailable", 500)
			return
		}
		total += 1 + 32 + 8 + record.Size
	}
	var anchor *os.File
	if !records[0].delta {
		if anchor, err = openRecord(dir, records[0]); err != nil {
			http.Error(w, "record unavailable", 500)
			return
		}
		defer anchor.Close()
	}
	defer s.pinChain(v.id, state.anchor().Version)()
	unlock()
	if s.commitHook != nil {
		s.commitHook("streaming", r)
	}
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
	for _, record := range records {
		prefix := make([]byte, 0, 41)
		kind := byte(1)
		if record.delta {
			kind = 2
		}
		prefix = append(prefix, kind)
		version, _ := hex.DecodeString(record.Version)
		prefix = append(prefix, version...)
		prefix = binary.BigEndian.AppendUint64(prefix, uint64(record.Size))
		if _, err := w.Write(prefix); err != nil {
			return
		}
		f := anchor
		if record.delta {
			if f, err = openRecord(dir, record); err != nil {
				// Never expected (the chain is pinned): the short body
				// fails the download, which the client retries.
				log.Printf("vault %s: %v", v.id, err)
				return
			}
		}
		_, err = copyCiphertext(w, io.NewSectionReader(f, 0, record.Size))
		if record.delta {
			f.Close()
		}
		if err != nil {
			return
		}
	}
}

// openRecord opens a committed record of the vault in dir, checking that it
// still has its committed size.
func openRecord(dir string, record snapshot) (*os.File, error) {
	f, err := os.Open(filepath.Join(dir, recordName(record.Version, record.delta)))
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || info.Size() != record.Size {
		f.Close()
		return nil, fmt.Errorf("record %s changed size", record.Version)
	}
	return f, nil
}

// A download streams its deltas after releasing the vault lock, so it pins
// the chain it reads (by its anchor): a superseded chain stays on disk, with
// the blobs only it references, exactly while a download reads it. Each
// snapshot commit and the end of each download of a superseded chain prune
// every superseded chain no download reads; a delta commit does when a
// chain was left behind. Each pinned chain needs a download in progress,
// so at most transferSlots chains (deviceTransfers per device) are pinned
// beside the current ones, each for at most its download's write deadline.

// pinChain marks a download of anchor's chain of vault id as streaming and
// returns its end. The caller holds the vault lock.
func (s *server) pinChain(id, anchor string) (unpin func()) {
	s.mu.Lock()
	if s.pins[id] == nil {
		s.pins[id] = map[string]int{}
	}
	s.pins[id][anchor]++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		if s.pins[id][anchor]--; s.pins[id][anchor] == 0 {
			delete(s.pins[id], anchor)
		}
		if len(s.pins[id]) == 0 {
			delete(s.pins, id)
		}
		_, left := s.pinned(id)
		s.mu.Unlock()
		if !left {
			return
		}
		// If the lock wait fails, the chain stays until the vault's next
		// commit, the end of another download, reclaim or a restart.
		unlock, err := s.lockVault(context.Background(), id)
		if err != nil {
			return
		}
		defer unlock()
		if state := s.state(id); servable(state) {
			s.pruneChains(filepath.Join(s.root, "vaults", id), id, state)
		}
	}
}

// pinned lists the anchors whose chains downloads of vault id read, and
// reports whether a superseded chain was left on disk. The caller holds
// s.mu.
func (s *server) pinned(id string) (anchors map[string]bool, left bool) {
	anchors = map[string]bool{}
	for anchor := range s.pins[id] {
		anchors[anchor] = true
	}
	return anchors, s.leftover[id]
}

// pruneChains removes every delta outside current's chain and the chains
// downloads read, and the blobs no retained delta references (pruneDeltas,
// collectBlobs). current is the vault's verified committed state. The
// caller holds the vault lock.
func (s *server) pruneChains(dir, id string, current *vaultState) {
	s.mu.Lock()
	keep, _ := s.pinned(id)
	keep[current.anchor().Version] = true
	// Chains read now stay behind; their downloads prune them at the end.
	if len(keep) > 1 {
		s.leftover[id] = true
	} else {
		delete(s.leftover, id)
	}
	s.mu.Unlock()
	pruneDeltas(dir, current, func(chain string) bool { return keep[chain] })
	collectBlobs(dir, time.Now(), current)
}

// superseded reports whether a superseded chain of vault id, whose anchor
// is current, was left on disk although no download reads it any more (its
// last download could not take the vault lock). The caller holds the vault
// lock.
func (s *server) superseded(id, current string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for anchor := range s.pins[id] {
		if anchor != current {
			return false // That download prunes when it ends.
		}
	}
	return s.leftover[id]
}
