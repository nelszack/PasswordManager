// pm-sync stores opaque encrypted vault snapshots. Run it behind an HTTPS reverse
// proxy, such as Caddy, nginx or Tailscale Serve.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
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
	Protocol int `json:"protocol"`
	// Version and Build are reported only to registered devices.
	Version string `json:"version,omitempty"`
	Build   string `json:"build,omitempty"`
	// Features lists optional protocol capabilities (comma-separated).
	Features string `json:"features"`
	// Instance is a random ID of the running process, also recorded in the
	// data directory's lock: --health-check matches the two. It says
	// nothing about the build.
	Instance string `json:"instance,omitempty"`
}

// versionInfo describes this executable (without an instance).
func versionInfo() serverVersion { return serverVersion{2, version, buildID, syncFeature, ""} }

const maxVault = 128 << 20

// maxWait bounds a waiting download (GET with Prefer: wait). Clients ask for
// exactly this (WAIT in crates/pm-core/src/cloud.rs, whose test parses this
// line) and allow for it on that request only. A wait extends its own
// connection deadlines (getVault); every other request keeps ServeHTTP's.
const maxWait = 270 * time.Second

// authRecheck is how often a waiting download checks that its device is
// still registered, so a revoked device's wait ends within this time. A
// variable so tests can shorten it.
var authRecheck = 10 * time.Second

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

// snapshot is one record of a chain: a full snapshot, or a delta.
type snapshot struct {
	// Version is the SHA-256 of the record's bytes (hex).
	Version string `json:"version"`
	Size    int64  `json:"size"`
	// A delta record (records.go): its vault, predecessor, anchor snapshot,
	// 1-based position after the anchor, the chain's delta bytes up to and
	// including it, and the blobs it references.
	delta bool
	vault string
	prev  string
	base  string
	seq   uint32
	total uint64
	blobs []string
}

// vaultInfo lists a vault: its head version and, as HEAD reports, the size
// of the snapshot its chain starts from.
type vaultInfo struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Size    int64  `json:"size"`
}
type server struct {
	root     string
	limits   limits
	mu       sync.Mutex
	watchers map[string]chan struct{} // Closed by a vault's next commit (index.go).
	// fences tracks, per vault and device ("vault/device") with uploads in
	// flight, those uploads and the device's last full download (fence),
	// under mu. An entry lives only while uploads are in flight.
	fences map[string]*fenceState
	// commitHook, when set (tests only), runs at points of a record commit:
	// "locked" right after the vault lock is taken, "publishing" before the
	// new head is published; and "streaming" when a chain download has
	// released the vault lock and starts sending its records.
	commitHook func(point string, r *http.Request)
	instance   string                 // This process's ID, as /v1/health and server.lock report it.
	pending    int64                  // Free space held for admitted uploads (storage.go).
	vaults     map[string]*vaultState // The vault index (index.go); nil marks a claimed new vault.
	// headless lists the vault directories that hold snapshots but no head
	// (removeAbandoned): absent to clients, counted against the vault
	// limit, never reclaimed, and continued by a first upload. Under mu.
	headless   map[string]bool
	vaultLocks map[string]*vaultLock
	// Admission (admission.go), under mu. Fields so tests can change them.
	slots           chan struct{}
	devices         map[string]*deviceUse
	deviceTransfers int
	deviceWaits     int
	// closing is closed when the server shuts down, ending every waiting
	// download (shutdown).
	closing   chan struct{}
	closeOnce sync.Once
	// pins counts, per vault and chain anchor, the downloads streaming that
	// chain; leftover marks the vaults with a superseded chain on disk
	// (pinChain). Under mu.
	pins     map[string]map[string]int
	leftover map[string]bool
	// permitsMu serializes claiming creation permits (permits.go).
	permitsMu sync.Mutex
	// openCreation lets any device create vaults without a permit: only
	// for tests that create many vaults.
	openCreation bool
	mux          *http.ServeMux
}

// newServer serves the storage under root, reading its vault index.
func newServer(root string, l limits) (*server, error) {
	vaults, listings, err := loadStorage(root)
	if err != nil {
		return nil, err
	}
	headless, err := removeAbandoned(root, vaults, listings)
	if err != nil {
		return nil, err
	}
	if err = recoverPermits(root, func(id string) permitFate {
		switch state, indexed := vaults[id]; {
		case servable(state):
			return permitUsed
		case indexed:
			// Rejected (damaged or unreadable): whether its creation
			// committed is decided at a start that verifies it.
			return permitUndecided
		default:
			// No head (headless or absent): the creation never published.
			return permitReleased
		}
	}); err != nil {
		return nil, err
	}
	s := &server{
		root:            root,
		limits:          l,
		watchers:        make(map[string]chan struct{}),
		fences:          make(map[string]*fenceState),
		instance:        randomID(),
		vaults:          vaults,
		headless:        headless,
		vaultLocks:      make(map[string]*vaultLock),
		slots:           make(chan struct{}, transferSlots),
		devices:         make(map[string]*deviceUse),
		deviceTransfers: deviceTransfers,
		deviceWaits:     deviceWaits,
		closing:         make(chan struct{}),
		pins:            make(map[string]map[string]int),
		leftover:        make(map[string]bool),
	}
	s.routes()
	return s, nil
}

// shutdown ends every waiting download at once (503, Retry-After), so a
// graceful stop never waits for them.
func (s *server) shutdown() {
	s.closeOnce.Do(func() { close(s.closing) })
}

// vaultLock serializes one vault's disk work: commits, and opening records
// for a download. Only admitted transfers wait for it (admission.go), and a
// wait ends when the request is cancelled or after requestTimeout, so
// waiters never pile up behind a slow commit.
type vaultLock struct {
	sem  chan struct{} // Holds a token while locked.
	refs int           // Holders and waiters; the entry goes at zero.
}

// errVaultBusy reports a vault lock wait that timed out.
var errVaultBusy = errors.New("vault busy")

// The global mutex protects accounting/events only; disk work uses per-vault locks.
// lockVault waits for a vault's lock until ctx ends or requestTimeout
// passes. The returned release is idempotent.
func (s *server) lockVault(ctx context.Context, id string) (func(), error) {
	s.mu.Lock()
	lock := s.vaultLocks[id]
	if lock == nil {
		lock = &vaultLock{sem: make(chan struct{}, 1)}
		s.vaultLocks[id] = lock
	}
	lock.refs++
	s.mu.Unlock()
	forget := func() {
		s.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(s.vaultLocks, id)
		}
		s.mu.Unlock()
	}
	timer := time.NewTimer(requestTimeout)
	defer timer.Stop()
	select {
	case lock.sem <- struct{}{}:
		return sync.OnceFunc(func() { <-lock.sem; forget() }), nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	case <-timer.C:
		forget()
		return nil, errVaultBusy
	}
}

// lockRefused answers a request whose vault lock wait ended (if the client
// cancelled, nobody reads it).
// fenceState is one vault and device's uploads in flight and the start of
// the device's last full download of the vault while they were.
type fenceState struct {
	uploads int
	fence   time.Time
}

// beginUpload registers an upload of vault id by device and returns when
// it arrived, and done, which unregisters it once it has finished.
func (s *server) beginUpload(id, device string) (arrived time.Time, done func()) {
	key := id + "/" + device
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fences[key]
	if f == nil {
		f = &fenceState{}
		s.fences[key] = f
	}
	f.uploads++
	// Taken under mu, so it orders against every fence.
	arrived = time.Now()
	return arrived, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if f.uploads--; f.uploads == 0 {
			delete(s.fences, key)
		}
	}
}

// fence makes a full download (GET without If-None-Match) of vault id a
// fence for device's own earlier uploads to it. Called before the download
// takes the vault lock, which waits for a commit in progress and under
// which it reads the state it serves; no upload by that device that
// arrived before the fence commits afterwards (putRecord checks under the
// same lock). A client that gave up on an upload without a reply
// downloads this way before forgetting it (docs/sync-deltas.md, Lost
// replies), so what it sees is final for those attempts. Only uploads in
// flight can be fenced, so without one there is nothing to record: an
// upload that arrives later is after the fence anyway.
func (s *server) fence(id, device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.fences[id+"/"+device]; f != nil {
		f.fence = time.Now()
	}
}

// fenced reports whether an upload of vault id by device (registered by
// beginUpload) that arrived at arrived predates that device's last full
// download of it (fence).
func (s *server) fenced(id, device string, arrived time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fences[id+"/"+device]
	return f != nil && arrived.Before(f.fence)
}

func lockRefused(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "vault busy", http.StatusServiceUnavailable)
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
// while request bodies arrive. current is nil for a vault without a head.
func uploadMatches(r *http.Request, current *vaultState) bool {
	if current != nil {
		return r.Header.Get("If-Match") == `"`+current.head().Version+`"`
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

// removeAbandoned deletes what interrupted commits and superseded chains
// leave inside vault directories. It classifies each directory and removes
// its staging files from the listing loadStorage read (so startup hashes
// each chain once, and a listing that fails keeps the vault whole and
// counted); pruning deltas and collecting blobs list it again, and remove
// nothing they cannot read. It returns the headless vaults. In a vault whose chain verified, staging files from atomicWrite,
// every chain but the current one (nothing reads one yet) and expired
// blobs are removed. A vault that failed verification is left exactly as it
// is, for its repair: nothing in it can be trusted to say what is
// superseded.
//
// A directory without a head keeps every file too: its head may have been
// lost after its upload was acknowledged. If it holds snapshots it is
// headless (onlySnapshots): absent to clients, so that a first upload
// continues it, counted against the vault limit and never reclaimed. Only a
// directory holding nothing but staging files is removed. Run before
// serving.
func removeAbandoned(root string, index map[string]*vaultState, listings map[string][]os.DirEntry) (headless map[string]bool, err error) {
	vaults := filepath.Join(root, "vaults")
	headless = map[string]bool{}
	for id, files := range listings {
		dir := filepath.Join(vaults, id)
		state, indexed := index[id]
		if indexed && !servable(state) {
			continue
		}
		if !indexed {
			if n := len(snapshotFiles(files)); n > 0 {
				log.Printf("vault %s has no head: its %d snapshot(s) are kept, and it is not served until a device with a creation permit uploads it again", id, n)
				headless[id] = true
				continue
			}
		}
		if err := removeStaging(dir, files); err != nil {
			return nil, err
		}
		if !indexed {
			_ = os.Remove(dir) // Only succeeds when nothing else remains.
			continue
		}
		anchor := state.anchor().Version
		pruneDeltas(dir, state, func(chain string) bool { return chain == anchor })
		collectBlobs(dir, time.Now(), state)
	}
	return headless, syncDirectory(vaults)
}

// snapshotFiles lists the snapshot files of a directory listing.
func snapshotFiles(files []os.DirEntry) []string {
	var names []string
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".vault") {
			names = append(names, f.Name())
		}
	}
	return names
}

// removeStaging removes the staging files atomicWrite and stageHead left
// in a vault directory, listed as files. The caller holds the vault lock
// or runs offline.
func removeStaging(dir string, files []os.DirEntry) error {
	for _, f := range files {
		if strings.HasPrefix(f.Name(), ".pending-") {
			if err := os.Remove(filepath.Join(dir, f.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// authorized returns the request's device credential ID (the token's
// SHA-256, also its revocation ID), or "" if it has no registered token.
func (s *server) authorized(r *http.Request) string {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return ""
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !validID(token, 32) {
		return ""
	}
	digest := sha256.Sum256([]byte(token))
	device := hex.EncodeToString(digest[:])
	f, err := os.Open(filepath.Join(s.root, "devices", device+".json"))
	if err != nil {
		return ""
	}
	defer f.Close()
	// Device metadata is never decoded for authorization: registration is a
	// readable, nonempty file. Read one byte instead of allocating/statting the
	// whole document. Reopen on every request so revocation takes effect now.
	var expected [1]byte
	if n, err := f.Read(expected[:]); err != nil || n != 1 {
		return ""
	}
	return device
}
func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// Every request gets its own deadlines (there are no fixed body timeouts) and
// is never cached. Routing and authentication are layered on per route in
// routes; handlers that transfer vault data take a transfer slot.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Errors mean the writer does not support deadlines (as in tests).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(requestTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func (s *server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		// The exact build helps an attacker more than a client: only
		// registered devices see it.
		info := versionInfo()
		info.Instance = s.instance
		if s.authorized(r) == "" {
			info.Version, info.Build = "", ""
		}
		writeJSON(w, info)
	})
	mux.Handle("GET /v1/vaults", s.auth(s.listVaults))
	// GET patterns also serve HEAD.
	mux.Handle("GET /v1/vaults/{id}", s.auth(s.vault(s.getVault)))
	mux.Handle("PUT /v1/vaults/{id}", s.auth(s.vault(s.putVault)))
	mux.Handle("PUT /v1/vaults/{id}/delta", s.auth(s.vault(s.putDelta)))
	mux.Handle("GET /v1/vaults/{id}/blobs/{blob}", s.auth(s.vault(s.getBlob)))
	mux.Handle("PUT /v1/vaults/{id}/blobs/{blob}", s.auth(s.vault(s.putBlob)))
	// Unknown paths still require a device credential before answering 404.
	mux.Handle("/", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) { http.NotFound(w, r) }))
	s.mux = mux
}

// deviceHandler serves a request from the device credential it names.
type deviceHandler func(w http.ResponseWriter, r *http.Request, device string)

// auth refuses requests without a registered device token.
func (s *server) auth(next deviceHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device := s.authorized(r)
		if device == "" {
			http.Error(w, "unauthorized", 401)
			return
		}
		next(w, r, device)
	})
}

// vaultRequest is one request for a vault. state is an immutable snapshot
// of the index taken without the vault lock: enough for metadata answers
// and early checks; anything that touches the vault's files admits the
// transfer, then locks the vault and looks again.
type vaultRequest struct {
	id     string
	device string
	state  *vaultState // Committed state; nil for a vault without one.
}

// vault validates the vault ID and looks up its committed state.
func (s *server) vault(next func(http.ResponseWriter, *http.Request, *vaultRequest)) deviceHandler {
	return func(w http.ResponseWriter, r *http.Request, device string) {
		id := r.PathValue("id")
		if !validID(id, 16) {
			http.NotFound(w, r)
			return
		}
		v := &vaultRequest{id: id, device: device, state: s.state(id)}
		if v.state != nil && v.state.err != nil {
			http.Error(w, "invalid vault metadata", 500)
			return
		}
		next(w, r, v)
	}
}

func (s *server) listVaults(w http.ResponseWriter, r *http.Request, _ string) {
	vaults := []vaultInfo{}
	s.mu.Lock()
	for id, state := range s.vaults {
		if state == nil {
			continue // A first commit in progress.
		}
		if state.err != nil {
			s.mu.Unlock()
			http.Error(w, "invalid vault metadata", 500)
			return
		}
		vaults = append(vaults, vaultInfo{id, state.head().Version, state.anchor().Size})
	}
	s.mu.Unlock()
	sort.Slice(vaults, func(i, j int) bool { return vaults[i].ID < vaults[j].ID })
	writeJSON(w, vaults)
}

// requestedWait is the Prefer: wait=N (RFC 7240) of a request, at most
// maxWait; zero without one.
func requestedWait(r *http.Request) time.Duration {
	for _, value := range r.Header.Values("Prefer") {
		for _, preference := range strings.FieldsFunc(value, func(c rune) bool { return c == ',' || c == ';' }) {
			name, seconds, ok := strings.Cut(strings.TrimSpace(preference), "=")
			if !ok || !strings.EqualFold(name, "wait") {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(seconds)); err == nil && n > 0 {
				return min(time.Duration(n)*time.Second, maxWait)
			}
		}
	}
	return 0
}

// getVault serves a vault's chain. With If-None-Match naming the current
// head and Prefer: wait=N, it first waits (at most maxWait) for the next
// commit: 304 if none came, otherwise the records after the named version.
func (s *server) getVault(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	var slot func()
	if v.state == nil && r.Method == http.MethodGet && r.Header.Get("If-None-Match") == "" {
		// A full download fences the device's earlier uploads (fence),
		// also when it finds no vault: a first commit in progress ends
		// first, and its vault is served if it committed. It is a transfer
		// from the start, so admission bounds the downloads waiting.
		var status int
		if slot, status = s.admitDevice(v.device); slot == nil {
			refuse(w, status)
			return
		}
		defer slot()
		s.fence(v.id, v.device)
		unlock, err := s.lockVault(r.Context(), v.id)
		if err != nil {
			lockRefused(w)
			return
		}
		v.state = s.state(v.id)
		unlock()
		if v.state != nil && v.state.err != nil {
			http.Error(w, "invalid vault metadata", 500)
			return
		}
	}
	if v.state == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodHead {
		// Metadata only: the version and its anchor snapshot's size.
		w.Header().Set("ETag", `"`+v.state.head().Version+`"`)
		nameWriteKey(w, v.state)
		w.Header().Set("Content-Length", strconv.FormatInt(v.state.anchor().Size, 10))
		w.WriteHeader(200)
		return
	}
	if !acceptsSync(r) {
		http.Error(w, "downloads require "+syncAccept+": "+syncFeature, 400)
		return
	}
	since := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("If-None-Match"), `"`), `"`)
	if !validID(since, 32) {
		since = ""
	}
	if since != "" && since == v.state.head().Version {
		if wait := requestedWait(r); wait > 0 {
			release, replaced, status := s.admitWait(v.device, v.id)
			if release == nil {
				refuse(w, status)
				return
			}
			// The wait outlives ServeHTTP's deadlines: an expiring read
			// deadline would cancel the request (and close the connection)
			// mid-wait. The reply then gets an ordinary deadline again.
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(wait + requestTimeout))
			_ = rc.SetWriteDeadline(time.Now().Add(wait + requestTimeout))
			ended := s.awaitChange(r, v, since, wait, replaced)
			release()
			_ = rc.SetReadDeadline(time.Now().Add(requestTimeout))
			_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
			switch ended {
			case waitCancelled:
				return
			case waitClosing:
				w.Header().Set("Retry-After", "5")
				http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
				return
			}
			// Also after a change: a device revoked during its wait never
			// receives what was committed after its revocation.
			if ended == waitRevoked || s.authorized(r) != v.device {
				http.Error(w, "unauthorized", 401)
				return
			}
			w.Header().Set("Preference-Applied", "wait="+strconv.Itoa(int(wait/time.Second)))
			v.state = s.state(v.id)
		}
		if since == v.state.head().Version {
			w.Header().Set("ETag", `"`+since+`"`)
			nameWriteKey(w, v.state)
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	s.serveChain(w, r, v, since, slot)
}

// How a waiting download ended (awaitChange).
const (
	waitEnded     = iota // A commit, the end of the wait, or a newer wait of the device for this vault.
	waitCancelled        // The client went away.
	waitRevoked          // The device credential was revoked.
	waitClosing          // The server is shutting down.
)

// awaitChange holds a waiting download until vault v moves past since, the
// wait passes, a newer wait of the same device for this vault replaces it
// (replaced), the client goes away, the device is revoked (checked every
// authRecheck) or the server shuts down.
func (s *server) awaitChange(r *http.Request, v *vaultRequest, since string, wait time.Duration, replaced <-chan struct{}) int {
	state, changed := s.watch(v.id)
	if state.head().Version != since {
		return waitEnded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	recheck := time.NewTicker(authRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-changed:
			return waitEnded
		case <-timer.C:
			return waitEnded
		case <-replaced:
			return waitEnded
		case <-r.Context().Done():
			return waitCancelled
		case <-s.closing:
			return waitClosing
		case <-recheck.C:
			if s.authorized(r) != v.device {
				return waitRevoked
			}
		}
	}
}

func (s *server) putVault(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	s.putRecord(w, r, v, false)
}

// putDelta appends one opaque client delta after the current head (If-Match).
func (s *server) putDelta(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	s.putRecord(w, r, v, true)
}

// Write authorization (docs/sync-deltas.md, "Write key"). Every write
// presents the vault's write key, which clients derive from the vault's data
// key; the server keeps only its SHA-256 in the head file. A device token
// alone therefore reads but cannot replace or extend a vault. A full
// snapshot may carry PM-New-Write-Key (a data-key rotation): its hash
// replaces the old one in the same head rename that publishes the snapshot.
//
// Replies name the installed key by PM-Write-Key-Id (writeKeyID): after a
// rotation whose reply was lost, or several rotations on one device, the
// client picks the matching key from its history instead of guessing.
const (
	writeKeyHeader    = "PM-Write-Key"
	newWriteKeyHeader = "PM-New-Write-Key"
	writeKeyIDHeader  = "PM-Write-Key-Id"
)

// writeKeyID names a stored write-key hash: the first 8 bytes of its
// SHA-256, in hex. It identifies the key among a client's own keys and
// reveals nothing usable about a 256-bit key.
func writeKeyID(hash [32]byte) string {
	id := sha256.Sum256(hash[:])
	return hex.EncodeToString(id[:8])
}

// nameWriteKey adds the installed key's ID to a reply about state.
func nameWriteKey(w http.ResponseWriter, state *vaultState) {
	if state != nil && state.err == nil {
		w.Header().Set(writeKeyIDHeader, writeKeyID(state.writeKey))
	}
}

// writeKeyHash parses a write-key header (64 lowercase hex) into its SHA-256.
func writeKeyHash(r *http.Request, name string) ([32]byte, bool) {
	value := r.Header.Get(name)
	if !validID(value, 32) {
		return [32]byte{}, false
	}
	raw, _ := hex.DecodeString(value)
	return sha256.Sum256(raw), true
}

// keyAllows reports whether hash is the write key of state (nil: no vault
// yet; creating one also needs a creation permit, permits.go).
func keyAllows(state *vaultState, hash [32]byte) bool {
	return state == nil || subtle.ConstantTimeCompare(state.writeKey[:], hash[:]) == 1
}

// keyRefused refuses a write key, naming the one state holds.
func keyRefused(w http.ResponseWriter, state *vaultState) {
	nameWriteKey(w, state)
	http.Error(w, "vault write key refused", http.StatusForbidden)
}

// hashingWriter hashes what it writes.
type hashingWriter struct {
	w io.Writer
	h hash.Hash
}

func (h *hashingWriter) Write(p []byte) (int, error) {
	n, err := h.w.Write(p)
	h.h.Write(p[:n])
	return n, err
}

// stage streams a request body of the declared size into a private file in
// the data directory (so an interrupted first upload is never listed),
// enforcing the transfer budget, and returns it with its SHA-256. On failure
// it has answered the request and the file is gone. On success the
// connection has no deadline left: the caller replies through replyAfter.
func stage(w http.ResponseWriter, r *http.Request, root string, size int64) (*os.File, string, bool) {
	rc := http.NewResponseController(w)
	f, err := os.CreateTemp(root, ".upload-")
	if err != nil {
		http.Error(w, "storage unavailable", 500)
		return nil, "", false
	}
	fail := func() (*os.File, string, bool) {
		f.Close()
		os.Remove(f.Name())
		return nil, "", false
	}
	_ = rc.SetWriteDeadline(transferDeadline(size))
	disk := &diskWriter{f: f}
	digest := &hashingWriter{disk, sha256.New()}
	n, err := copyCiphertext(digest, io.LimitReader(&rateReader{body: r.Body, rc: rc, start: time.Now()}, size+1))
	if err != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
		// Never wait for the rest of a failed body: drop the connection.
		w.Header().Set("Connection", "close")
		code, message := uploadFailure(disk.err, err)
		http.Error(w, message, code)
		return fail()
	}
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	if n != size {
		_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
		http.Error(w, "upload does not match its Content-Length", 400)
		return fail()
	}
	return f, hex.EncodeToString(digest.h.Sum(nil)), true
}

// replyAfter is w for a request whose body is staged: the reply gets an
// ordinary write deadline when it starts, so the time a commit spends
// waiting for the vault lock and flushing to disk never cuts off the reply
// that acknowledges it (a client that loses it must reconcile).
func replyAfter(w http.ResponseWriter) http.ResponseWriter { return &replyWriter{ResponseWriter: w} }

type replyWriter struct {
	http.ResponseWriter
	started bool
}

func (w *replyWriter) start() {
	if !w.started {
		w.started = true
		_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(requestTimeout))
	}
}

func (w *replyWriter) WriteHeader(code int) {
	w.start()
	w.ResponseWriter.WriteHeader(code)
}

func (w *replyWriter) Write(p []byte) (int, error) {
	w.start()
	return w.ResponseWriter.Write(p)
}

func (w *replyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// declaredSize checks an upload's Content-Length against limit.
func declaredSize(w http.ResponseWriter, r *http.Request, limit int64) (int64, bool) {
	size := r.ContentLength
	switch {
	case size < 0:
		http.Error(w, "uploads must declare Content-Length", 411)
	case size == 0:
		http.Error(w, "empty upload", 400)
	case size > limit:
		http.Error(w, "upload exceeds the vault size limit", 413)
	default:
		return size, true
	}
	return 0, false
}

func (s *server) putRecord(w http.ResponseWriter, r *http.Request, v *vaultRequest, delta bool) {
	arrived, done := s.beginUpload(v.id, v.device)
	defer done()
	id, state := v.id, v.state
	dir := filepath.Join(s.root, "vaults", id)
	// A delta always names an existing head; If-None-Match never applies.
	if !uploadMatches(r, state) || (delta && state == nil) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	key, ok := writeKeyHash(r, writeKeyHeader)
	if !ok || !keyAllows(state, key) {
		keyRefused(w, state)
		return
	}
	if state == nil && !s.mayCreate(v.device, id) {
		createRefused(w)
		return
	}
	committedKey := key
	if r.Header.Get(newWriteKeyHeader) != "" {
		next, ok := writeKeyHash(r, newWriteKeyHeader)
		if !ok || delta || state == nil {
			http.Error(w, "a new write key needs a full snapshot of an existing vault", 400)
			return
		}
		committedKey = next
	}
	sizeLimit := int64(maxVault)
	if delta {
		sizeLimit = maxDelta
	}
	// Space is admitted, and later the transfer timed, by the declared size.
	size, ok := declaredSize(w, r, sizeLimit)
	if !ok {
		return
	}
	if delta {
		if reason := deltaRefusal(state, size); reason != "" {
			http.Error(w, reason, 409)
			return
		}
	}
	if state == nil && !s.roomForVault(id) {
		http.Error(w, "vault limit reached", 507)
		return
	}
	slot, status := s.admitDevice(v.device)
	if slot == nil {
		refuse(w, status)
		return
	}
	defer slot()
	// Neither admission, which may prune other vaults' history, nor the
	// network transfer holds this vault.
	release, err := s.admit(r.Context(), size+maxHeadBytes)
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
	f, version, ok := stage(w, r, s.root, size)
	if !ok {
		return
	}
	w = replyAfter(w)
	defer os.Remove(f.Name())
	// Keep the staged descriptor until the commit-time CAS check, so losing
	// writers never force their unused bodies to stable storage.
	defer f.Close()
	next := snapshot{Version: version, Size: size, delta: delta}
	if delta {
		h, err := parseDelta(f, size)
		if err != nil || h.vault != id {
			http.Error(w, "invalid delta record", 400)
			return
		}
		next.prev, next.base, next.seq, next.blobs, next.vault = h.prev, h.anchor, h.seq, h.blobs, h.vault
	}
	// Serialize the durable commit, not the network transfer. A competing
	// writer may have advanced this vault while this body was arriving.
	unlock, err := s.lockVault(r.Context(), id)
	if err != nil {
		lockRefused(w)
		return
	}
	defer unlock()
	if s.commitHook != nil {
		s.commitHook("locked", r)
	}
	// An attempt its client gave up on, or one that a later full download
	// by the same device fenced, never commits (fenceUploads).
	if r.Context().Err() != nil || s.fenced(id, v.device, arrived) {
		http.Error(w, "upload abandoned by its client; retry", http.StatusServiceUnavailable)
		return
	}
	current := s.state(id)
	if !uploadMatches(r, current) || (delta && (current == nil || next.prev != current.head().Version)) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	if !keyAllows(current, key) {
		keyRefused(w, current)
		return
	}
	if delta {
		if next.seq != current.head().seq+1 || next.base != current.anchor().Version {
			http.Error(w, "delta does not continue the current chain", 400)
			return
		}
		if reason := deltaRefusal(current, size); reason != "" {
			http.Error(w, reason, 409)
			return
		}
		// Every blob the delta references must already be stored, so a
		// committed record never names a blob the server lacks.
		if missing := s.missingBlobs(dir, next.blobs); len(missing) > 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusFailedDependency)
			_ = json.NewEncoder(w).Encode(map[string][]string{"missing": missing})
			return
		}
	}
	if current == nil {
		// Counted against the vault limit until the commit fails or publishes.
		if !s.claimVault(id) {
			http.Error(w, "vault limit reached", 507)
			return
		}
		defer s.unclaimVault(id)
		// The permit is claimed durably before anything of the vault is
		// published, and released unless the commit publishes the vault (a
		// head visible but not confirmed durable keeps it claimed, for the
		// startup recovery to settle).
		if err = s.claimPermit(v.device, id); errors.Is(err, errPermitClaimed) {
			createRefused(w)
			return
		} else if err != nil {
			http.Error(w, "could not claim the creation permit", 500)
			return
		}
		defer func() {
			if s.state(id) == nil {
				s.releasePermit(v.device, id)
			}
		}()
	}
	// A visible head proves an earlier commit flushed this directory's entry
	// in its parent before publishing; only a headless directory (new, or
	// left by a failed first commit) needs its parent flushed now.
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		http.Error(w, "storage unavailable", 500)
		return
	}
	if current == nil {
		if err = syncDirectory(filepath.Dir(dir)); err != nil {
			http.Error(w, "could not save vault directory", 500)
			return
		}
	}
	name := recordName(version, delta)
	pending, err := stageHead(dir, name, committedKey)
	if err != nil {
		http.Error(w, "could not save upload", 500)
		return
	}
	defer os.Remove(pending.Name())
	// Both are durable before either gets its name. Until the renames,
	// a failure leaves the vault exactly as it was.
	if err = errors.Join(syncTogether(f, pending), f.Close(), pending.Close()); err != nil {
		http.Error(w, "could not save upload", 500)
		return
	}
	if err = renameSnapshot(f.Name(), filepath.Join(dir, name)); err != nil {
		http.Error(w, "could not save snapshot", 500)
		return
	}
	committed := current.advance(next, committedKey)
	if s.commitHook != nil {
		s.commitHook("publishing", r)
	}
	if err = publishHead(dir, pending.Name()); err != nil {
		if errors.Is(err, errNotDurable) {
			// Visible on disk: readers must see what a restart would serve.
			s.publish(id, committed)
			logCommit(id, committed.head(), v.device, " (not confirmed durable)")
		}
		http.Error(w, "commit outcome uncertain; check current version", 500)
		return
	}
	// Keep current plus a small number of previous versions. Never delete current.
	if !delta {
		previous := history(dir, version)
		for i := 0; i < len(previous)-max(s.limits.keep-1, 0); i++ {
			_ = removeSnapshot(filepath.Join(dir, previous[i].Name()))
		}
		s.pruneChains(dir, id, committed)
	} else if s.superseded(id, committed.anchor().Version) {
		s.pruneChains(dir, id, committed)
	}
	if current == nil {
		// A headless directory's staging files go once its first head
		// is durable; its snapshots are history like any (retention above).
		if files, err := readDir(dir); err == nil {
			_ = removeStaging(dir, files)
		}
		s.usePermit(v.device, id)
	}
	s.publish(id, committed)
	logCommit(id, committed.head(), v.device, "")
	w.Header().Set("ETag", `"`+version+`"`)
	nameWriteKey(w, committed)
	// Release free space, the transfer slot and this vault before a slow
	// client reads its reply.
	release()
	slot()
	unlock()
	writeJSON(w, committed.head())
}

// logCommit records which device credential committed each version. The
// credential ID is the token's hash, also its revocation ID.
func logCommit(id string, record snapshot, device, note string) {
	kind := "snapshot"
	if record.delta {
		kind = "delta"
	}
	log.Printf("commit vault=%s version=%s %s bytes=%d device=%s%s", id, record.Version, kind, record.Size, device, note)
}

// claimDataDir takes the data directory's lock, held for the process's
// lifetime, and records this build and the server's instance ID in it for
// --health-check.
func claimDataDir(root, instance string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(root, "server.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another sync server owns this data directory")
	}
	running := versionInfo()
	running.Instance = instance
	info, _ := json.Marshal(running)
	if err = lock.Truncate(0); err == nil {
		_, err = lock.WriteAt(info, 0)
	}
	if err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// healthCheck verifies that a running server owns root, is this build, and
// is the server answering at url. The build is read from the data
// directory's lock file, since /v1/health reveals it only to registered
// devices; the instance ID in both proves they are the same process.
func healthCheck(root, url string) error {
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		return errors.New("health check must use a loopback HTTP endpoint")
	}
	lock, err := os.Open(filepath.Join(root, "server.lock"))
	if err != nil {
		return fmt.Errorf("no sync server data in %s: %w", root, err)
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == nil {
		return fmt.Errorf("no running sync server owns %s", root)
	}
	var running serverVersion
	if json.NewDecoder(io.LimitReader(lock, 4096)).Decode(&running) != nil || !validID(running.Instance, 16) {
		return errors.New("the running sync server did not record its build")
	}
	instance := running.Instance
	running.Instance = ""
	if running != versionInfo() {
		return errors.New("running sync server does not match the installed binary")
	}
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	res, err := client.Get(url + "/v1/health")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var remote serverVersion
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&remote) != nil ||
		remote.Instance != instance || remote.Protocol != running.Protocol || remote.Features != running.Features {
		return errors.New("the server at this address is not the one running on this data directory")
	}
	return nil
}

func main() {
	showVersion := flag.Bool("version", false, "Print sync server version and protocol as JSON")
	health := flag.String("health-check", "", "Verify that the server running on --data is this executable and answers at this loopback URL")
	root := flag.String("data", "./sync-data", "Private storage directory")
	listen := flag.String("listen", "127.0.0.1:8788", "Listen address; use an HTTPS reverse proxy such as Tailscale Serve")
	minFree := flag.Int64("min-free", 200<<20, "Bytes to keep free on the storage filesystem; older snapshots are pruned, then uploads refused")
	maxVaults := flag.Int("max-vaults", 64, "Maximum number of vaults")
	keep := flag.Int("keep", 3, "Snapshots retained per vault, including current")
	add := flag.String("add-device", "", "Create a device credential with this label, then exit")
	credential := flag.String("credential-file", "", "New private file receiving the device token")
	revoke := flag.String("revoke-device", "", "Revoke device by its credential ID, then exit")
	allowCreate := flag.String("allow-create", "", "Let the device with this credential ID create one new vault, then exit")
	permitVault := flag.String("vault", "", "With --allow-create: the only vault ID the permit may create")
	permitTTL := flag.Duration("permit-ttl", time.Hour, "With --allow-create: how long the permit stays valid")
	flag.Parse()
	if *showVersion {
		b, _ := json.Marshal(versionInfo())
		fmt.Println(string(b))
		return
	}
	if *health != "" {
		if err := healthCheck(*root, *health); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *minFree < 0 || *maxVaults < 1 || *keep < 1 {
		log.Fatal("min-free must not be negative, and max-vaults and keep must be at least 1")
	}
	for _, dir := range []string{*root, filepath.Join(*root, "devices"), filepath.Join(*root, "vaults"), filepath.Join(*root, "permits")} {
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
		_ = os.Remove(permitPath(*root, *revoke))
		return
	}
	if *allowCreate != "" {
		if err := grantPermit(*root, *allowCreate, *permitVault, *permitTTL, time.Now()); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Device %s may create one new vault until %s.\n", *allowCreate, time.Now().Add(*permitTTL).UTC().Format(time.RFC3339))
		return
	}
	instance := randomID()
	lock, err := claimDataDir(*root, instance)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	// Remove only incomplete uploads left by a terminated process.
	pending, _ := filepath.Glob(filepath.Join(*root, ".upload-*"))
	for _, p := range pending {
		_ = os.Remove(p)
	}
	s, err := newServer(*root, limits{keep: *keep, minFree: *minFree, maxVaults: *maxVaults})
	if err != nil {
		log.Fatal(err)
	}
	s.instance = instance
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	ln, err := listener(context.Background(), *listen)
	if err != nil {
		log.Fatal(err)
	}
	// Body deadlines are per request (see ServeHTTP); headers stay short.
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-stop.Done()
		// Waiting downloads end at once; transfers and commits in progress
		// get a moment to finish.
		s.shutdown()
		ctx, done := context.WithTimeout(context.Background(), shutdownGrace)
		defer done()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("Encrypted vault sync listening on %s", *listen)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-stopped
	log.Printf("Encrypted vault sync stopped")
}

// shutdownGrace bounds how long a stopping server lets requests in progress
// finish.
const shutdownGrace = 15 * time.Second

// listener listens on addr with TCP keepalive tuned so that a client that
// vanished without closing its connection (sleep, a network change) is
// noticed within about a minute, freeing its waiting download. Behind a
// reverse proxy the proxy is the peer; waits then rely on admitWait's
// replacement.
func listener(ctx context.Context, addr string) (net.Listener, error) {
	config := net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3,
	}}
	return config.Listen(ctx, "tcp", addr)
}
