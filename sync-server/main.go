// pm-sync stores opaque encrypted vault snapshots. Run it behind an HTTPS reverse
// proxy, such as Caddy, nginx or Tailscale Serve.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = "dev"
var buildID = "dev"

type serverVersion struct {
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
	Build    string `json:"build"`
	// Features lists optional protocol capabilities (comma-separated).
	Features string `json:"features"`
}

func versionInfo() serverVersion { return serverVersion{1, version, buildID, chainFeature} }

const maxVault = 128 << 20

// Upload overhead bound: legacy JSON head, or the 20-byte v2 metadata header
// plus its 38-byte head symlink. Retained metadata is included in actual usage.
const maxHeadBytes = 64

// Requests get a short deadline; vault transfers instead fail only after a
// period without progress (or a size-based cap), so large vaults on slow
// links complete while stalled clients are still disconnected.
// Variables only so tests can shorten them.
var (
	requestTimeout = 60 * time.Second
	transferIdle   = 60 * time.Second
)

const minTransferRate = 32 << 10 // bytes per second assumed for absolute caps

func transferDeadline(size int64) time.Time {
	return time.Now().Add(requestTimeout + time.Duration(size/minTransferRate)*time.Second)
}

// progressReader extends the read deadline after each read that makes progress.
type progressReader struct {
	io.Reader
	rc  *http.ResponseController
	cap time.Time
}

func (r progressReader) Read(p []byte) (int, error) {
	deadline := time.Now().Add(transferIdle)
	if deadline.After(r.cap) {
		deadline = r.cap
	}
	_ = r.rc.SetReadDeadline(deadline)
	return r.Reader.Read(p)
}

// diskWriter records write failures so they are not reported as client errors.
type diskWriter struct {
	f   *os.File
	err error
}

func (w *diskWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

// uploadFailure maps a failed body transfer to a status code: storage errors
// are the server's, read errors and timeouts the client's.
func uploadFailure(disk, err error) (int, string) {
	switch {
	case errors.Is(disk, syscall.ENOSPC) || errors.Is(disk, syscall.EDQUOT):
		return 507, "server storage is full"
	case disk != nil:
		return 500, "could not save upload"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return 408, "upload timed out"
	default:
		return 400, "upload interrupted"
	}
}

type snapshot struct {
	Version string `json:"version"`
	Size    int64  `json:"size"`
	record  bool   // v2 immutable record; never part of the HTTP representation
	// A delta record (delta_store.go): its predecessor, the anchor snapshot,
	// its 1-based position after the anchor, and the chain's delta bytes.
	delta bool
	prev  string
	base  string
	seq   uint32
	total uint64
}
type vaultInfo struct {
	ID string `json:"id"`
	snapshot
}
type server struct {
	root       string
	budget     int64
	keep       int
	mu         sync.Mutex
	changed    chan struct{}
	generation string
	reserved   int64 // Upload space reserved while request bodies stream without mu.
	used       int64
	vaultLocks map[string]*vaultLock
	slots      chan struct{}
	mux        *http.ServeMux
}

// newServer serves the storage under root. Storage usage is reconstructed
// here, once: reservations then cover all in-flight disk work.
func newServer(root string, budget int64, keep int) (*server, error) {
	used, err := directoryUsage(filepath.Join(root, "vaults"))
	if err != nil {
		return nil, err
	}
	s := &server{
		root:       root,
		budget:     budget,
		keep:       keep,
		changed:    make(chan struct{}),
		generation: randomID(),
		used:       used,
		vaultLocks: make(map[string]*vaultLock),
		slots:      make(chan struct{}, 16),
	}
	s.routes()
	return s, nil
}

type vaultLock struct {
	mu   sync.Mutex
	refs int
}

// The global mutex protects accounting/events only; disk work uses per-vault locks.
func (s *server) lockVault(id string) func() {
	s.mu.Lock()
	lock := s.vaultLocks[id]
	if lock == nil {
		lock = &vaultLock{}
		s.vaultLocks[id] = lock
	}
	lock.refs++
	s.mu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(s.vaultLocks, id)
		}
		s.mu.Unlock()
	}
}
func directoryUsage(root string) (int64, error) {
	var used int64
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			used += info.Size()
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	return used, err
}

// notifyChanged wakes event long-polls: some vault's head changed.
func (s *server) notifyChanged() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.generation = randomID()
	s.mu.Unlock()
}

// reservation is upload quota held while a body streams without s.mu. It is
// settled exactly once: released unused, or, once a commit has started
// (track), converted into the bytes the commit actually left in its vault
// directory. Both run idempotently, so one deferred settle covers every
// early return.
type reservation struct {
	s      *server
	bytes  int64
	dir    string
	before int64
	track  bool
	done   bool
}

// reserve takes bytes of quota; the caller holds s.mu.
func (s *server) reserve(bytes int64) *reservation {
	s.reserved += bytes
	return &reservation{s: s, bytes: bytes}
}

// tracking records dir's usage before a commit writes to it. The caller
// holds the vault lock until settle.
func (r *reservation) tracking(dir string) error {
	before, err := directoryUsage(dir)
	if err != nil {
		return err
	}
	r.dir, r.before, r.track = dir, before, true
	return nil
}

// settle releases the reservation and accounts what a tracked commit wrote,
// including partially committed or failed writes and orphan snapshots. If
// the directory cannot be scanned, the whole reservation stays counted.
func (r *reservation) settle() {
	if r.done {
		return
	}
	r.done = true
	var used int64
	if r.track {
		if after, err := directoryUsage(r.dir); err != nil {
			used = r.bytes
		} else {
			used = after - r.before
		}
	}
	r.s.mu.Lock()
	r.s.reserved -= r.bytes
	r.s.used += used
	r.s.mu.Unlock()
}
func validID(s string, size int) bool {
	if len(s) != size*2 {
		return false
	}
	for i := range s {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// Check both before streaming and under the commit lock: writers can race
// while request bodies arrive.
func uploadMatches(r *http.Request, current snapshot, exists bool) bool {
	if exists {
		return r.Header.Get("If-Match") == `"`+current.Version+`"`
	}
	return r.Header.Get("If-None-Match") == "*"
}
func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// syncFile flushes snapshot data before publishing a head. A variable for fault injection.
var syncFile = func(f *os.File) error { return f.Sync() }

// Filesystem operations used by commit/retention, injectable in fault tests.
var renameSnapshot = os.Rename
var removeSnapshot = os.Remove

// syncDirectory flushes a directory's entries. A variable so tests can fail it.
var syncDirectory = func(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// errNotDurable reports that atomicWrite replaced the file, so readers already
// see the new content, but the directory entry could not be flushed.
var errNotDurable = errors.New("written but not durable")

func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", errNotDurable, err)
	}
	return nil
}

// history lists a vault's snapshots other than current, oldest first.
// Commits are serialized per vault, so modification order is commit order.
func history(dir, current string) []os.FileInfo {
	files, _ := os.ReadDir(dir)
	var previous []os.FileInfo
	for _, e := range files {
		if strings.HasSuffix(e.Name(), ".vault") && e.Name() != current+".vault" {
			if i, err := e.Info(); err == nil {
				previous = append(previous, i)
			}
		}
	}
	sort.Slice(previous, func(i, j int) bool { return previous[i].ModTime().Before(previous[j].ModTime()) })
	return previous
}

// reclaimHistory removes this vault's previous snapshots, oldest first, until
// an upload of need bytes fits the budget. Pruning normally runs only after a
// commit, so without this a vault whose retained copies fill the budget could
// never upload again. The current snapshot is never removed. The caller holds
// the vault lock and not s.mu.
func (s *server) reclaimHistory(id string, current snapshot, exists bool, need int64) {
	dir := filepath.Join(s.root, "vaults", id)
	keepName := ""
	if exists {
		keepName = current.anchor()
	}
	removed := false
	for _, old := range history(dir, keepName) {
		s.mu.Lock()
		fits := s.budget-s.used-s.reserved-maxHeadBytes >= need
		s.mu.Unlock()
		if fits {
			break
		}
		if removeSnapshot(filepath.Join(dir, old.Name())) != nil {
			break
		}
		removed = true
		s.mu.Lock()
		s.used -= old.Size()
		s.mu.Unlock()
	}
	if removed {
		_ = syncDirectory(dir)
		pruneDeltas(dir)
	}
}

// removeAbandoned deletes what interrupted commits leave inside vault
// directories: snapshots of a vault whose first head was never written (the
// client was told the outcome is uncertain and sees no vault, so it uploads
// again) and staging files from atomicWrite. Run before serving.
func removeAbandoned(root string) error {
	vaults := filepath.Join(root, "vaults")
	entries, err := os.ReadDir(vaults)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name(), 16) {
			continue
		}
		dir := filepath.Join(vaults, e.Name())
		_, err := os.Lstat(filepath.Join(dir, "head.json"))
		headless := errors.Is(err, os.ErrNotExist)
		if err != nil && !headless {
			return err
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, f := range files {
			name := f.Name()
			if strings.HasPrefix(name, ".pending-") || (headless && (strings.HasSuffix(name, ".vault") ||
				strings.HasSuffix(name, ".delta") || name == legacyMarker)) {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					return err
				}
			}
		}
		if headless {
			_ = os.Remove(dir) // Only succeeds when nothing else remains.
		} else {
			pruneDeltas(dir)
		}
	}
	return syncDirectory(vaults)
}
func (s *server) authorized(r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return false
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !validID(token, 32) {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	f, err := os.Open(filepath.Join(s.root, "devices", hex.EncodeToString(digest[:])+".json"))
	if err != nil {
		return false
	}
	defer f.Close()
	// Device metadata is never decoded for authorization: registration is a
	// readable, nonempty file. Read one byte instead of allocating/statting the
	// whole document. Reopen on every request so revocation takes effect now.
	var expected [1]byte
	n, err := f.Read(expected[:])
	return err == nil && n == 1
}
func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func (s *server) head(id string) (snapshot, error) {
	dir := filepath.Join(s.root, "vaults", id)
	if target, err := os.Readlink(filepath.Join(dir, "head.json")); err == nil {
		if strings.HasSuffix(target, ".delta") {
			return deltaHead(dir, target)
		}
		return s.recordHead(dir, target)
	}
	var h snapshot
	b, err := os.ReadFile(filepath.Join(dir, "head.json"))
	if err != nil {
		return h, err
	}
	err = json.Unmarshal(b, &h)
	if err == nil && (!validID(h.Version, 16) || h.Size <= 0 || h.Size > maxVault) {
		err = errors.New("invalid snapshot metadata")
	}
	if err == nil {
		// An interrupted --rollback-storage can leave a legacy head naming a
		// still-wrapped record of the same version and size.
		name := h.Version + ".vault"
		if info, statErr := os.Stat(filepath.Join(dir, name)); statErr == nil && info.Size() == h.Size+recordHeaderSize {
			if r, recErr := s.recordHead(dir, name); recErr == nil && r.Size == h.Size {
				h.record = true
			}
		}
	}
	return h, err
}

// Every request gets its own deadlines (there are no fixed body timeouts) and
// is never cached. Routing, authentication, and the transfer-slot limit are
// layered on per route in routes.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Errors mean the writer does not support deadlines (as in tests).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(requestTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(featuresHeader, chainFeature)
	s.mux.ServeHTTP(w, r)
}

func (s *server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, versionInfo())
	})
	mux.Handle("GET /v1/events", s.auth(s.events))
	mux.Handle("GET /v1/vaults", s.auth(s.limited(s.listVaults)))
	// GET patterns also serve HEAD.
	mux.Handle("GET /v1/vaults/{id}", s.auth(s.limited(s.vault(s.getVault))))
	mux.Handle("PUT /v1/vaults/{id}", s.auth(s.limited(s.vault(s.putVault))))
	mux.Handle("PUT /v1/vaults/{id}/delta", s.auth(s.limited(s.vault(s.putDelta))))
	// Unknown paths still require a device credential before answering 404.
	mux.Handle("/", s.auth(http.NotFound))
	s.mux = mux
}

// auth refuses requests without a registered device token.
func (s *server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		next(w, r)
	})
}

// limited bounds concurrent storage work; extra requests are refused, not queued.
func (s *server) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			http.Error(w, "busy", 503)
			return
		}
		next(w, r)
	}
}

// vaultRequest is one request for a vault, holding its per-vault lock until
// unlock (which is idempotent and also runs when the handler returns).
type vaultRequest struct {
	id      string
	head    snapshot
	exists  bool
	release func()
	locked  bool
}

func (v *vaultRequest) unlock() {
	if v.locked {
		v.release()
		v.locked = false
	}
}

// vault validates the vault ID, locks it, and reads its current head.
func (s *server) vault(next func(http.ResponseWriter, *http.Request, *vaultRequest)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id, 16) {
			http.NotFound(w, r)
			return
		}
		v := &vaultRequest{id: id, release: s.lockVault(id), locked: true}
		defer v.unlock()
		h, err := s.head(id)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "storage unavailable", 500)
			return
		}
		v.head, v.exists = h, err == nil
		next(w, r, v)
	}
}

// events long-polls until the change generation differs from `since`.
func (s *server) events(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	generation, changed := s.generation, s.changed
	s.mu.Unlock()
	if r.URL.Query().Get("since") == generation {
		// Clients give up after 35 s (REQUEST_TIMEOUT in src/cloud.rs); keep
		// this wait shorter so an idle long-poll ends normally.
		timer := time.NewTimer(25 * time.Second)
		defer timer.Stop()
		select {
		case <-changed:
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}
	s.mu.Lock()
	generation = s.generation
	s.mu.Unlock()
	writeJSON(w, map[string]string{"generation": generation})
}

func (s *server) listVaults(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(filepath.Join(s.root, "vaults"))
	if err != nil {
		http.Error(w, "storage unavailable", 500)
		return
	}
	vaults := []vaultInfo{}
	for _, e := range entries {
		if e.IsDir() && validID(e.Name(), 16) {
			release := s.lockVault(e.Name())
			h, err := s.head(e.Name())
			release()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				http.Error(w, "invalid vault metadata", 500)
				return
			}
			vaults = append(vaults, vaultInfo{e.Name(), h})
		}
	}
	writeJSON(w, vaults)
}

func (s *server) getVault(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	rc := http.NewResponseController(w)
	id, h := v.id, v.head
	if !v.exists {
		http.NotFound(w, r)
		return
	}
	dir := filepath.Join(s.root, "vaults", id)
	if acceptsChain(r) {
		s.serveChain(w, r, v)
		return
	}
	if r.Method == http.MethodGet {
		markLegacyReader(dir)
	}
	if h.delta {
		// An older client can read neither the delta nor a stale anchor as
		// current. It retries; new clients now publish a full snapshot.
		if r.Method == http.MethodHead {
			size, err := s.anchorSize(dir, h)
			if err != nil {
				http.Error(w, "invalid snapshot", 500)
				return
			}
			w.Header().Set("ETag", `"`+h.Version+`"`)
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			w.WriteHeader(200)
			return
		}
		w.Header().Set("Retry-After", "300")
		http.Error(w, "vault is waiting for an updated client to publish a full snapshot", 503)
		return
	}
	w.Header().Set("ETag", `"`+h.Version+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	f, err := os.Open(filepath.Join(s.root, "vaults", id, h.Version+".vault"))
	if err != nil {
		http.Error(w, "snapshot unavailable", 500)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	offset := int64(0)
	if h.record {
		offset = recordHeaderSize
	}
	if err != nil || info.Size() != h.Size+offset {
		http.Error(w, "invalid snapshot", 500)
		return
	}
	// Snapshots are immutable. An open descriptor remains valid if a later
	// commit prunes its directory entry while this client is downloading.
	v.unlock()
	_ = rc.SetWriteDeadline(transferDeadline(h.Size))
	http.ServeContent(w, r, "vault", time.Time{}, io.NewSectionReader(f, offset, h.Size))
}

func (s *server) putVault(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	s.putRecord(w, r, v, false)
}

// putDelta appends one opaque client delta after the current head (If-Match).
func (s *server) putDelta(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	s.putRecord(w, r, v, true)
}

func (s *server) putRecord(w http.ResponseWriter, r *http.Request, v *vaultRequest, delta bool) {
	rc := http.NewResponseController(w)
	id, h, exists := v.id, v.head, v.exists
	dir := filepath.Join(s.root, "vaults", id)
	headerSize := int64(recordHeaderSize)
	if delta {
		headerSize = deltaHeaderSize
	}
	// A delta always names an existing head; If-None-Match never applies.
	if !uploadMatches(r, h, exists) || (delta && !exists) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	if delta {
		reason, err := s.deltaRefusal(dir, h, max(r.ContentLength, 0))
		if err != nil {
			http.Error(w, "storage unavailable", 500)
			return
		}
		if reason != "" {
			http.Error(w, reason, 409)
			return
		}
	}
	// Reserve quota without holding any lock during the network transfer.
	s.mu.Lock()
	sizeLimit := int64(maxVault)
	if delta {
		sizeLimit = maxDelta
	}
	if r.ContentLength > sizeLimit {
		s.mu.Unlock()
		http.Error(w, "upload exceeds the vault size limit", 413)
		return
	}
	if r.ContentLength > 0 && s.budget-s.used-s.reserved-maxHeadBytes < r.ContentLength {
		// Retained history must not lock a growing vault out of the quota.
		s.mu.Unlock()
		s.reclaimHistory(id, h, exists, r.ContentLength)
		s.mu.Lock()
	}
	limit := min(sizeLimit, s.budget-s.used-s.reserved-maxHeadBytes)
	if limit <= 0 || r.ContentLength > limit {
		s.mu.Unlock()
		http.Error(w, "storage quota reached", 507)
		return
	}
	available := limit
	if r.ContentLength > 0 {
		available = r.ContentLength
	}
	quota := s.reserve(available + maxHeadBytes)
	s.mu.Unlock()
	// Runs before the vault wrapper's unlock, so a tracked commit is
	// measured while this vault is still locked.
	defer quota.settle()
	v.unlock()
	// Stage outside vault directories so an interrupted first upload is never listed.
	f, err := os.CreateTemp(s.root, ".upload-")
	if err != nil {
		http.Error(w, "storage unavailable", 500)
		return
	}
	defer os.Remove(f.Name())
	// Reserve space for the authenticated header; publish it only after CAS.
	if _, err = f.Write(make([]byte, headerSize)); err != nil {
		f.Close()
		http.Error(w, "could not save upload", 500)
		return
	}
	finish := transferDeadline(maxVault)
	_ = rc.SetWriteDeadline(finish)
	disk := &diskWriter{f: f}
	n, err := copyCiphertext(disk, io.LimitReader(progressReader{r.Body, rc, finish}, available+1))
	// The reply itself gets an ordinary deadline from here on.
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
	if err != nil {
		f.Close()
		code, message := uploadFailure(disk.err, err)
		http.Error(w, message, code)
		return
	}
	if n == 0 {
		f.Close()
		http.Error(w, "empty upload", 400)
		return
	}
	if n > available {
		f.Close()
		if limit >= sizeLimit {
			http.Error(w, "upload exceeds the vault size limit", 413)
		} else {
			http.Error(w, "storage quota reached", 507)
		}
		return
	}
	// Keep the staged descriptor until the commit-time CAS check, so losing
	// writers never force their unused bodies to stable storage.
	defer f.Close()
	// Serialize the durable commit, not the network transfer. A competing
	// writer may have advanced this vault while this body was arriving.
	v.release, v.locked = s.lockVault(id), true
	current, err := s.head(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "storage unavailable", 500)
		return
	}
	present := err == nil
	if !uploadMatches(r, current, present) || (delta && !present) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	if delta {
		reason, err := s.deltaRefusal(dir, current, n)
		if err != nil {
			http.Error(w, "storage unavailable", 500)
			return
		}
		if reason != "" {
			http.Error(w, reason, 409)
			return
		}
	}
	// Only this vault is scanned; unrelated commits continue concurrently.
	if err = quota.tracking(dir); err != nil {
		http.Error(w, "storage unavailable", 500)
		return
	}
	// A visible head proves an earlier commit flushed this directory's entry
	// in its parent before publishing; only a headless directory (new, or
	// left by a failed first commit) needs its parent flushed now.
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		http.Error(w, "storage unavailable", 500)
		return
	}
	if !present {
		if err = syncDirectory(filepath.Dir(dir)); err != nil {
			http.Error(w, "could not save vault directory", 500)
			return
		}
	}
	version := randomID()
	header, name := recordHeader(version, n), version+".vault"
	next := snapshot{Version: version, Size: n, record: true}
	if delta {
		next = snapshot{Version: version, Size: n, delta: true, prev: current.Version, base: current.anchor(),
			seq: current.seq + 1, total: current.total + uint64(n)}
		header, name = deltaHeader(version, next.prev, next.base, next.seq, next.total, n), version+".delta"
	}
	if _, err = f.WriteAt(header, 0); err == nil {
		err = syncFile(f)
	}
	if err != nil {
		http.Error(w, "could not save upload", 500)
		return
	}
	if err = f.Close(); err != nil {
		http.Error(w, "could not save upload", 500)
		return
	}
	if err = renameSnapshot(f.Name(), filepath.Join(dir, name)); err != nil {
		http.Error(w, "could not save snapshot", 500)
		return
	}
	if err = publishHead(dir, name); err != nil {
		if errors.Is(err, errNotDurable) {
			s.notifyChanged()
		}
		http.Error(w, "commit outcome uncertain; check current version", 500)
		return
	}
	// Keep current plus a small number of previous versions. Never delete current.
	if !delta {
		previous := history(dir, version)
		for i := 0; i < len(previous)-max(s.keep-1, 0); i++ {
			_ = removeSnapshot(filepath.Join(dir, previous[i].Name()))
		}
		pruneDeltas(dir)
	}
	s.notifyChanged()
	w.Header().Set("ETag", `"`+version+`"`)
	// Release accounting and this vault before a slow client reads its reply.
	quota.settle()
	v.unlock()
	writeJSON(w, next)
}

func main() {
	rollback := flag.Bool("rollback-storage", false, "Convert current snapshots to the legacy storage format, then exit (offline)")
	showVersion := flag.Bool("version", false, "Print sync server version and protocol as JSON")
	healthCheck := flag.String("health-check", "", "Verify a running local server matches this executable")
	root := flag.String("data", "./sync-data", "Private storage directory")
	listen := flag.String("listen", "127.0.0.1:8788", "Listen address; use an HTTPS reverse proxy such as Tailscale Serve")
	budget := flag.Int64("max-storage", 256<<20, "Maximum vault storage bytes, including upload headroom")
	keep := flag.Int("keep", 3, "Snapshots retained per vault, including current")
	add := flag.String("add-device", "", "Create a device credential with this label, then exit")
	credential := flag.String("credential-file", "", "New private file receiving the device token")
	revoke := flag.String("revoke-device", "", "Revoke device by its credential ID, then exit")
	flag.Parse()
	if *showVersion {
		b, _ := json.Marshal(versionInfo())
		fmt.Println(string(b))
		return
	}
	if *healthCheck != "" {
		if !strings.HasPrefix(*healthCheck, "http://127.0.0.1:") {
			log.Fatal("health check must use a loopback HTTP endpoint")
		}
		client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
		res, err := client.Get(*healthCheck + "/v1/health")
		if err != nil {
			log.Fatal(err)
		}
		defer res.Body.Close()
		var remote serverVersion
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&remote) != nil || remote != versionInfo() {
			log.Fatal("running sync server does not match the installed binary")
		}
		return
	}
	if *budget < maxVault || *keep < 1 {
		log.Fatal("max-storage must be at least 128 MiB and keep at least 1")
	}
	for _, dir := range []string{*root, filepath.Join(*root, "devices"), filepath.Join(*root, "vaults")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			log.Fatal(err)
		}
	}
	if *add != "" {
		if *credential == "" {
			log.Fatal("--credential-file is required")
		}
		token := randomID() + randomID()
		digest := sha256.Sum256([]byte(token))
		id := hex.EncodeToString(digest[:])
		f, err := os.OpenFile(*credential, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if _, err = f.WriteString(token + "\n"); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			log.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"name": *add, "created": time.Now().UTC().Format(time.RFC3339)})
		if err = atomicWrite(filepath.Join(*root, "devices", id+".json"), b); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Device credential written to %s. Revoke with --revoke-device %s\n", *credential, id)
		return
	}
	if *revoke != "" {
		if !validID(*revoke, 32) {
			log.Fatal("invalid credential ID")
		}
		if err := os.Remove(filepath.Join(*root, "devices", *revoke+".json")); err != nil {
			log.Fatal(err)
		}
		return
	}
	lock, err := os.OpenFile(filepath.Join(*root, "server.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatal("another sync server owns this data directory")
	}
	// Remove only incomplete uploads left by a terminated process.
	pending, _ := filepath.Glob(filepath.Join(*root, ".upload-*"))
	for _, p := range pending {
		_ = os.Remove(p)
	}
	if err := removeAbandoned(*root); err != nil {
		log.Fatal(err)
	}
	s, err := newServer(*root, *budget, *keep)
	if err != nil {
		log.Fatal(err)
	}
	if *rollback {
		if err := s.rollbackStorage(); err != nil {
			log.Fatal(err)
		}
		return
	}
	// Body deadlines are per request (see ServeHTTP); headers stay short.
	srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Encrypted vault sync listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
