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
	"time"
)

// Delta sync (docs/sync-deltas.md). A vault's cloud copy is a chain: one full
// snapshot (the anchor, a v2 record) followed by up to maxChain opaque delta
// records that clients encrypt, authenticate and chain end to end. The
// server only orders them by compare-and-swap on the head version.
//
// A delta record file is PMD1 || SHA-256(domain || version || prev || anchor
// || seq || total || length)[:16] || prev || anchor || be32 seq || be64 total
// || client bytes, where total is the size of every delta in the chain up to
// and including this one. head.json links to the newest record (.vault or
// .delta). Older binaries read binary data through the link and refuse the
// vault; they never misread it.
const deltaHeaderSize = 64

var deltaMagic = []byte("PMD1")

const (
	// chainFeature is the capability a client requests with chainAccept and
	// a server advertises in featuresHeader and /v1/health.
	chainFeature   = "chain-v1"
	chainAccept    = "PM-Sync-Accept"
	featuresHeader = "PM-Sync-Features"
	formatHeader   = "PM-Sync-Format"
	wantedHeader   = "PM-Sync-Snapshot"
	// maxChain bounds the deltas after one anchor; a client compacts earlier.
	maxChain = 64
	// maxDelta bounds one delta body; the chain is also bounded by its anchor.
	maxDelta = 16 << 20
	// legacyMarker records the last read by a client without chain support.
	// While it is fresh, deltas are refused so that client keeps working.
	legacyMarker = "legacy-reader"
)

var legacyWindow = 7 * 24 * time.Hour

func deltaHeader(version, prev, anchor string, seq uint32, total uint64, size int64) []byte {
	v, _ := hex.DecodeString(version)
	p, _ := hex.DecodeString(prev)
	a, _ := hex.DecodeString(anchor)
	var fixed [12]byte
	binary.BigEndian.PutUint32(fixed[:4], seq)
	binary.BigEndian.PutUint64(fixed[4:], total)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(size))
	digest := sha256.New()
	digest.Write([]byte("pm-sync delta metadata v1\x00"))
	digest.Write(v)
	digest.Write(p)
	digest.Write(a)
	digest.Write(fixed[:])
	digest.Write(length[:])
	header := make([]byte, 0, deltaHeaderSize)
	header = append(header, deltaMagic...)
	header = append(header, digest.Sum(nil)[:16]...)
	header = append(header, p...)
	header = append(header, a...)
	return append(header, fixed[:]...)
}

// anchor is the version of the full snapshot a head's chain starts from.
func (h snapshot) anchor() string {
	if h.delta {
		return h.base
	}
	return h.Version
}

// deltaHead reads and authenticates a delta record's server header.
func deltaHead(dir, target string) (snapshot, error) {
	if !strings.HasSuffix(target, ".delta") || !validID(strings.TrimSuffix(target, ".delta"), 16) {
		return snapshot{}, errors.New("invalid delta link")
	}
	f, err := os.Open(filepath.Join(dir, target))
	if err != nil {
		return snapshot{}, fmt.Errorf("invalid delta record: %v", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return snapshot{}, err
	}
	h := snapshot{Version: strings.TrimSuffix(target, ".delta"), Size: info.Size() - deltaHeaderSize, delta: true}
	if !info.Mode().IsRegular() || h.Size <= 0 || h.Size > maxDelta {
		return snapshot{}, errors.New("invalid delta record size")
	}
	header := make([]byte, deltaHeaderSize)
	if _, err := io.ReadFull(f, header); err != nil {
		return snapshot{}, err
	}
	h.prev = hex.EncodeToString(header[20:36])
	h.base = hex.EncodeToString(header[36:52])
	h.seq = binary.BigEndian.Uint32(header[52:56])
	h.total = binary.BigEndian.Uint64(header[56:64])
	if h.seq == 0 || h.seq > maxChain || h.total < uint64(h.Size) ||
		!bytes.Equal(header, deltaHeader(h.Version, h.prev, h.base, h.seq, h.total, h.Size)) {
		return snapshot{}, errors.New("invalid delta record header")
	}
	return h, nil
}

// chain lists a head's records, anchor first. Every link is checked: the
// predecessor's position, anchor and cumulative size must line up.
func (s *server) chain(dir string, h snapshot) ([]snapshot, error) {
	records := []snapshot{h}
	for current := h; current.delta; {
		var previous snapshot
		var err error
		if current.seq == 1 {
			if current.prev != current.base {
				return nil, errors.New("delta chain does not start at its anchor")
			}
			previous, err = s.recordHead(dir, current.base+".vault")
		} else {
			previous, err = deltaHead(dir, current.prev+".delta")
			if err == nil && (previous.seq != current.seq-1 || previous.base != current.base ||
				previous.total+uint64(current.Size) != current.total) {
				err = errors.New("delta chain link mismatch")
			}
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
	return records, nil
}

func acceptsChain(r *http.Request) bool {
	for _, value := range strings.Split(r.Header.Get(chainAccept), ",") {
		if strings.TrimSpace(value) == chainFeature {
			return true
		}
	}
	return false
}

// markLegacyReader notes a read by a client without chain support. Best
// effort: the marker only steers new clients toward full snapshots.
func markLegacyReader(dir string) {
	path := filepath.Join(dir, legacyMarker)
	now := time.Now()
	if os.Chtimes(path, now, now) != nil {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			f.Close()
		}
	}
}

func legacyReaderActive(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, legacyMarker))
	return err == nil && time.Since(info.ModTime()) < legacyWindow
}

// snapshotWanted asks new clients to publish a full snapshot: an older client
// is reading this vault and cannot read its current delta.
func snapshotWanted(dir string, h snapshot) bool {
	return h.delta && legacyReaderActive(dir)
}

// anchorSize is the ciphertext size of a head's anchor snapshot.
func (s *server) anchorSize(dir string, h snapshot) (int64, error) {
	if !h.delta {
		return h.Size, nil
	}
	anchor, err := s.recordHead(dir, h.base+".vault")
	return anchor.Size, err
}

// deltaRefusal explains why a delta cannot follow head h (empty if it can).
// size < 0 checks everything except the body size.
func (s *server) deltaRefusal(dir string, h snapshot, size int64) (string, error) {
	switch {
	case !h.record && !h.delta:
		return "a full snapshot is required (legacy snapshot)", nil
	case h.seq+1 > maxChain:
		return "a full snapshot is required (chain is full)", nil
	case legacyReaderActive(dir):
		return "a full snapshot is required (an older client uses this vault)", nil
	}
	if size >= 0 {
		anchor, err := s.anchorSize(dir, h)
		if err != nil {
			return "", err
		}
		if h.total+uint64(size) > uint64(anchor) {
			return "a full snapshot is required (deltas exceed the snapshot)", nil
		}
	}
	return "", nil
}

// pruneDeltas removes delta records whose anchor snapshot no longer exists
// (pruned history, or an abandoned commit). Deltas of the current chain
// always have their anchor. The caller holds the vault lock or runs offline.
func pruneDeltas(dir string) {
	files, _ := os.ReadDir(dir)
	removed := false
	for _, e := range files {
		if !strings.HasSuffix(e.Name(), ".delta") {
			continue
		}
		h, err := deltaHead(dir, e.Name())
		if err == nil {
			if _, statErr := os.Lstat(filepath.Join(dir, h.base+".vault")); !errors.Is(statErr, os.ErrNotExist) {
				continue
			}
		}
		if removeSnapshot(filepath.Join(dir, e.Name())) == nil {
			removed = true
		}
	}
	if removed {
		_ = syncDirectory(dir)
	}
}

// serveChain answers a client that accepts chain-v1. If-None-Match names
// the version the client has: the current head answers 304; a version in the
// current chain gets only the records after it; anything else gets the
// anchor and every delta. Body: "PMC1", then per record kind (1 snapshot,
// 2 delta) || version[16] || be64 length || bytes.
func (s *server) serveChain(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	rc := http.NewResponseController(w)
	dir := filepath.Join(s.root, "vaults", v.id)
	h := v.head
	w.Header().Set("ETag", `"`+h.Version+`"`)
	if snapshotWanted(dir, h) {
		w.Header().Set(wantedHeader, "wanted")
	}
	since := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("If-None-Match"), `"`), `"`)
	if since == h.Version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	records := []snapshot{h}
	if h.delta {
		var err error
		if records, err = s.chain(dir, h); err != nil {
			http.Error(w, "invalid delta chain", 500)
			return
		}
	}
	start := 0
	for i, record := range records {
		if record.Version == since && validID(since, 16) {
			start = i + 1
		}
	}
	type part struct {
		kind   byte
		record snapshot
		file   *os.File
		offset int64
	}
	var parts []part
	defer func() {
		for _, p := range parts {
			p.file.Close()
		}
	}()
	total := int64(4)
	for _, record := range records[start:] {
		p := part{kind: 1, record: record, offset: recordHeaderSize}
		name := record.Version + ".vault"
		if record.delta {
			p.kind, p.offset, name = 2, deltaHeaderSize, record.Version+".delta"
		} else if !record.record {
			p.offset = 0 // A legacy head: bare ciphertext.
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			http.Error(w, "snapshot unavailable", 500)
			return
		}
		parts = append(parts, p)
		parts[len(parts)-1].file = f
		if info, err := f.Stat(); err != nil || info.Size() != record.Size+p.offset {
			http.Error(w, "invalid snapshot", 500)
			return
		}
		total += 1 + 16 + 8 + record.Size
	}
	// Records are immutable; open descriptors survive later pruning.
	v.unlock()
	w.Header().Set("Content-Type", "application/vnd.pm-sync.chain")
	w.Header().Set(formatHeader, chainFeature)
	w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
	_ = rc.SetWriteDeadline(transferDeadline(total))
	w.WriteHeader(200)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write([]byte("PMC1")); err != nil {
		return
	}
	for _, p := range parts {
		prefix := make([]byte, 0, 25)
		prefix = append(prefix, p.kind)
		version, _ := hex.DecodeString(p.record.Version)
		prefix = append(prefix, version...)
		prefix = binary.BigEndian.AppendUint64(prefix, uint64(p.record.Size))
		if _, err := w.Write(prefix); err != nil {
			return
		}
		if _, err := copyCiphertext(w, io.NewSectionReader(p.file, p.offset, p.record.Size)); err != nil {
			return
		}
	}
}
