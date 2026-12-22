package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Attachment blobs (docs/sync-deltas.md, "Blobs"). A delta references
// attachments by blob ID instead of carrying their content; the blobs are
// stored once per vault as opaque files vaults/<id>/blobs/<blob ID>. The ID
// is the client's keyed content digest (a MAC under the vault's data key),
// so the server cannot check it: clients authenticate every blob they read
// (its ID is associated data of its own encryption). Uploads need the
// vault's write key; a blob is never served for another vault.
//
// Collection: a blob stays while any delta record retained in its vault
// directory declares it (its cleartext, authenticated header lists them), or
// for blobGrace after its upload, the window in which a client uploads the
// blobs a delta needs and then the delta. A snapshot commit prunes every
// delta of the chains it supersedes, so their blobs go once their grace
// ends. Collection runs under the vault lock after a snapshot commit, before
// refusing a blob over maxVaultBlobs, and at startup; a delta
// commit checks under the same lock that every blob it declares exists, so a
// committed record never names a collected blob.
const (
	// maxBlob is the largest sealed blob: a 5 MiB attachment
	// (MAX_ATTACHMENT_BYTES in crates/pm-core/src/vault/attachments.rs) and
	// the 48-byte seal.
	maxBlob = 5<<20 + 48
	// maxVaultBlobs bounds the blob bytes stored per vault. A blob past it
	// is refused with 409 and blobQuotaMessage: the client then uploads a
	// full snapshot (attachments inline), which supersedes every delta.
	maxVaultBlobs = 128 << 20
	blobGrace     = time.Hour
)

var blobMagic = []byte("PMBLOB\x00\x01")

// blobQuotaMessage is the body of the 409 refusing a blob over
// maxVaultBlobs; clients fall back to a full snapshot.
const blobQuotaMessage = "vault attachment storage is full; upload a full snapshot"

// blobRequest validates the blob ID of a request.
func blobRequest(w http.ResponseWriter, r *http.Request, v *vaultRequest) (string, bool) {
	blob := r.PathValue("blob")
	if v.state == nil || !validID(blob, 32) {
		http.NotFound(w, r)
		return "", false
	}
	return blob, true
}

// missingBlobs lists the blobs of ids not stored for the vault in dir. The
// caller holds the vault lock.
func (s *server) missingBlobs(dir string, ids []string) []string {
	var missing []string
	for _, id := range ids {
		if info, err := os.Lstat(filepath.Join(dir, "blobs", id)); err != nil || !info.Mode().IsRegular() {
			missing = append(missing, id)
		}
	}
	return missing
}

// blobBytes is the size of every blob stored in dir, or an error if it
// cannot be counted (never a smaller count).
func blobBytes(dir string) (int64, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "blobs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			return 0, err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total, nil
}

func (s *server) putBlob(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	blob, ok := blobRequest(w, r, v)
	if !ok {
		return
	}
	if v.state == nil {
		http.NotFound(w, r)
		return
	}
	key, ok := writeKeyHash(r, writeKeyHeader)
	if !ok || !keyAllows(v.state, key) {
		keyRefused(w, v.state)
		return
	}
	size, ok := declaredSize(w, r, maxBlob)
	if !ok {
		return
	}
	if size < int64(len(blobMagic))+40 {
		http.Error(w, "invalid blob", 400)
		return
	}
	slot, status := s.admitDevice(v.device)
	if slot == nil {
		refuse(w, status)
		return
	}
	defer slot()
	release, err := s.admit(r.Context(), size)
	if errors.Is(err, errVaultBusy) || r.Context().Err() != nil {
		lockRefused(w)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", 500)
		return
	}
	if release == nil {
		http.Error(w, "server storage is full", 507)
		return
	}
	defer release()
	f, _, ok := stage(w, r, s.root, size)
	if !ok {
		return
	}
	w = replyAfter(w)
	defer os.Remove(f.Name())
	defer f.Close()
	prefix := make([]byte, len(blobMagic))
	if _, err := f.ReadAt(prefix, 0); err != nil || !bytes.Equal(prefix, blobMagic) {
		http.Error(w, "invalid blob", 400)
		return
	}
	unlock, err := s.lockVault(r.Context(), v.id)
	if err != nil {
		lockRefused(w)
		return
	}
	defer unlock()
	current := s.state(v.id)
	if current == nil || current.err != nil {
		http.NotFound(w, r)
		return
	}
	if !keyAllows(current, key) {
		keyRefused(w, current)
		return
	}
	dir := filepath.Join(s.root, "vaults", v.id, "blobs")
	target := filepath.Join(dir, blob)
	var existing int64
	if info, err := os.Lstat(target); err == nil {
		existing = info.Size()
	}
	over := func() (bool, error) {
		stored, err := blobBytes(filepath.Dir(dir))
		return stored-existing+size > maxVaultBlobs, err
	}
	full, err := over()
	if err == nil && full {
		collectBlobs(filepath.Dir(dir), time.Now(), current)
		full, err = over()
	}
	if err != nil {
		http.Error(w, "storage unavailable", 500)
		return
	}
	if full {
		http.Error(w, blobQuotaMessage, http.StatusConflict)
		return
	}
	if err = os.Mkdir(dir, 0700); err == nil {
		err = syncDirectory(filepath.Dir(dir))
	} else if errors.Is(err, os.ErrExist) {
		err = nil
	}
	if err == nil {
		err = syncFile(f)
	}
	if err == nil {
		err = f.Close()
	}
	// A blob with this ID that is already stored holds the same content
	// (the ID is the content's keyed digest); replacing it is harmless and
	// repairs a damaged copy.
	if err == nil {
		err = renameSnapshot(f.Name(), target)
	}
	if err == nil {
		err = syncDirectory(dir)
	}
	if err != nil {
		http.Error(w, "could not save blob", 500)
		return
	}
	release()
	slot()
	unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) getBlob(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	blob, ok := blobRequest(w, r, v)
	if !ok {
		return
	}
	slot, status := s.admitDevice(v.device)
	if slot == nil {
		refuse(w, status)
		return
	}
	defer slot()
	// Open under the lock, so collection cannot remove the file first.
	unlock, err := s.lockVault(r.Context(), v.id)
	if err != nil {
		lockRefused(w)
		return
	}
	f, err := os.Open(filepath.Join(s.root, "vaults", v.id, "blobs", blob))
	unlock()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBlob {
		http.Error(w, "invalid blob", 500)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	_ = http.NewResponseController(w).SetWriteDeadline(transferDeadline(info.Size()))
	w.WriteHeader(200)
	if r.Method != http.MethodHead {
		_, _ = copyCiphertext(w, io.NewSectionReader(f, 0, info.Size()))
	}
}

// collectBlobs removes the blobs of the vault in dir that no retained delta
// declares and that are older than blobGrace, and interrupted staging files.
// A delta whose header cannot be read keeps every blob (it is pruned with
// its anchor), and so does every blob current, the verified chain,
// declares. The caller holds the vault lock or runs offline.
func collectBlobs(dir string, now time.Time, current *vaultState) {
	blobs := filepath.Join(dir, "blobs")
	entries, err := os.ReadDir(blobs)
	if err != nil {
		return
	}
	referenced := map[string]bool{}
	for _, record := range current.records {
		for _, id := range record.blobs {
			referenced[id] = true
		}
	}
	deltas, ok := retainedDeltas(dir)
	if !ok {
		return
	}
	for _, h := range deltas {
		if h == nil {
			return
		}
		for _, id := range h.blobs {
			referenced[id] = true
		}
	}
	removed := false
	for _, e := range entries {
		name := e.Name()
		info, err := e.Info()
		if err != nil {
			continue
		}
		stale := strings.HasPrefix(name, ".pending-") || (validID(name, 32) && !referenced[name])
		if stale && now.Sub(info.ModTime()) >= blobGrace && removeSnapshot(filepath.Join(blobs, name)) == nil {
			removed = true
		}
	}
	if removed {
		_ = syncDirectory(blobs)
	}
}

// storedBlobs lists a vault's blob IDs (for tests and diagnostics).
func storedBlobs(dir string) []string {
	entries, _ := os.ReadDir(filepath.Join(dir, "blobs"))
	var ids []string
	for _, e := range entries {
		if validID(e.Name(), 32) {
			ids = append(ids, e.Name())
		}
	}
	sort.Strings(ids)
	return ids
}
