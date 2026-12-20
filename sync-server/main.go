// pm-sync stores opaque encrypted vault snapshots. Run it behind an HTTPS reverse
// proxy, such as Caddy, nginx or Tailscale Serve.
package main

import (
	"context"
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
func versionInfo() serverVersion { return serverVersion{1, version, buildID, chainFeature, ""} }

const maxVault = 128 << 20

// eventsLongPoll is how long /v1/events waits for a change. Clients give up
// after 35 s (REQUEST_TIMEOUT in crates/pm-core/src/cloud.rs, whose test
// parses this line); staying shorter lets an idle long-poll end normally.
const eventsLongPoll = 25 * time.Second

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
	// A delta record (delta_store.go): its predecessor, the anchor snapshot,
	// its 1-based position after the anchor, and the chain's delta bytes.
	delta bool
	prev  string
	base  string
	seq   uint32
	total uint64
}

// vaultInfo lists a vault: its head version and, as HEAD reports, the size
// of the snapshot its chain starts from.
type vaultInfo struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Size    int64  `json:"size"`
}
type server struct {
	root       string
	limits     limits
	mu         sync.Mutex
	changed    chan struct{}
	generation string
	instance   string                 // This process's ID, as /v1/health and server.lock report it.
	pending    int64                  // Free space held for admitted uploads (storage.go).
	vaults     map[string]*vaultState // The vault index (index.go); nil marks a claimed new vault.
	vaultLocks map[string]*vaultLock
	// Admission (admission.go), under mu. Fields so tests can change them.
	slots           chan struct{}
	devices         map[string]*deviceUse
	deviceTransfers int
	deviceWaits     int
	mux             *http.ServeMux
}

// newServer serves the storage under root, reading its vault index.
func newServer(root string, l limits) (*server, error) {
	vaults, err := loadIndex(root)
	if err != nil {
		return nil, err
	}
	s := &server{
		root:            root,
		limits:          l,
		changed:         make(chan struct{}),
		generation:      randomID(),
		instance:        randomID(),
		vaults:          vaults,
		vaultLocks:      make(map[string]*vaultLock),
		slots:           make(chan struct{}, transferSlots),
		devices:         make(map[string]*deviceUse),
		deviceTransfers: deviceTransfers,
		deviceWaits:     deviceWaits,
	}
	s.routes()
	return s, nil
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
func lockRefused(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "vault busy", http.StatusServiceUnavailable)
}

// notifyChanged wakes event long-polls: some vault's head changed.
func (s *server) notifyChanged() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.generation = randomID()
	s.mu.Unlock()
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
				strings.HasSuffix(name, ".delta"))) {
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
	mux.Handle("GET /v1/events", s.auth(s.events))
	mux.Handle("GET /v1/vaults", s.auth(s.listVaults))
	// GET patterns also serve HEAD.
	mux.Handle("GET /v1/vaults/{id}", s.auth(s.vault(s.getVault)))
	mux.Handle("PUT /v1/vaults/{id}", s.auth(s.vault(s.putVault)))
	mux.Handle("PUT /v1/vaults/{id}/delta", s.auth(s.vault(s.putDelta)))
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

// events long-polls until the change generation differs from `since`.
func (s *server) events(w http.ResponseWriter, r *http.Request, device string) {
	s.mu.Lock()
	generation, changed := s.generation, s.changed
	s.mu.Unlock()
	if r.URL.Query().Get("since") == generation {
		release, status := s.admitDevice(device, true)
		if release == nil {
			refuse(w, status)
			return
		}
		defer release()
		timer := time.NewTimer(eventsLongPoll)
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

func (s *server) getVault(w http.ResponseWriter, r *http.Request, v *vaultRequest) {
	if v.state == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodHead {
		// Metadata only: the version and its anchor snapshot's size.
		w.Header().Set("ETag", `"`+v.state.head().Version+`"`)
		w.Header().Set("Content-Length", strconv.FormatInt(v.state.anchor().Size, 10))
		w.WriteHeader(200)
		return
	}
	if !acceptsChain(r) {
		http.Error(w, "downloads require "+chainAccept+": "+chainFeature, 400)
		return
	}
	s.serveChain(w, r, v)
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
	id, state := v.id, v.state
	dir := filepath.Join(s.root, "vaults", id)
	headerSize := int64(recordHeaderSize)
	if delta {
		headerSize = deltaHeaderSize
	}
	// A delta always names an existing head; If-None-Match never applies.
	if !uploadMatches(r, state) || (delta && state == nil) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	sizeLimit := int64(maxVault)
	if delta {
		sizeLimit = maxDelta
	}
	// Space is admitted, and later the transfer timed, by the declared size.
	size := r.ContentLength
	switch {
	case size < 0:
		http.Error(w, "uploads must declare Content-Length", 411)
		return
	case size == 0:
		http.Error(w, "empty upload", 400)
		return
	case size > sizeLimit:
		http.Error(w, "upload exceeds the vault size limit", 413)
		return
	}
	if delta {
		if reason := deltaRefusal(state, size); reason != "" {
			http.Error(w, reason, 409)
			return
		}
	}
	if state == nil && !s.roomForVault() {
		http.Error(w, "vault limit reached", 507)
		return
	}
	slot, status := s.admitDevice(v.device, false)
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
	_ = rc.SetWriteDeadline(transferDeadline(size))
	disk := &diskWriter{f: f}
	n, err := copyCiphertext(disk, io.LimitReader(&rateReader{body: r.Body, rc: rc, start: time.Now()}, size+1))
	// The reply itself gets an ordinary deadline from here on.
	_ = rc.SetWriteDeadline(time.Now().Add(requestTimeout))
	if err != nil {
		f.Close()
		// Never wait for the rest of a failed body: drop the connection.
		w.Header().Set("Connection", "close")
		code, message := uploadFailure(disk.err, err)
		http.Error(w, message, code)
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	if n != size {
		f.Close()
		http.Error(w, "upload does not match its Content-Length", 400)
		return
	}
	// Keep the staged descriptor until the commit-time CAS check, so losing
	// writers never force their unused bodies to stable storage.
	defer f.Close()
	// Serialize the durable commit, not the network transfer. A competing
	// writer may have advanced this vault while this body was arriving.
	unlock, err := s.lockVault(r.Context(), id)
	if err != nil {
		lockRefused(w)
		return
	}
	defer unlock()
	current := s.state(id)
	if !uploadMatches(r, current) || (delta && current == nil) {
		http.Error(w, "vault changed; reconcile both copies", 412)
		return
	}
	if delta {
		if reason := deltaRefusal(current, n); reason != "" {
			http.Error(w, reason, 409)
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
	version := randomID()
	header, name := recordHeader(version, n), version+".vault"
	next := snapshot{Version: version, Size: n}
	if delta {
		h := current.head()
		next = snapshot{Version: version, Size: n, delta: true, prev: h.Version, base: current.anchor().Version,
			seq: h.seq + 1, total: h.total + uint64(n)}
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
			// Visible on disk: readers must see what a restart would serve.
			s.publish(id, current.advance(next))
			s.notifyChanged()
			logCommit(id, next, v.device, " (not confirmed durable)")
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
		pruneDeltas(dir)
	}
	s.publish(id, current.advance(next))
	s.notifyChanged()
	logCommit(id, next, v.device, "")
	w.Header().Set("ETag", `"`+version+`"`)
	// Release free space, the transfer slot and this vault before a slow
	// client reads its reply.
	release()
	slot()
	unlock()
	writeJSON(w, next)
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
	if err := removeAbandoned(*root); err != nil {
		log.Fatal(err)
	}
	s, err := newServer(*root, limits{keep: *keep, minFree: *minFree, maxVaults: *maxVaults})
	if err != nil {
		log.Fatal(err)
	}
	s.instance = instance
	// Body deadlines are per request (see ServeHTTP); headers stay short.
	srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Encrypted vault sync listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
