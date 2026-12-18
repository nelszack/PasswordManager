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
	limits     limits
	mu         sync.Mutex
	changed    chan struct{}
	generation string
	pending    int64                  // Free space held for admitted uploads (storage.go).
	vaults     map[string]*vaultState // The vault index (index.go); nil marks a claimed new vault.
	vaultLocks map[string]*vaultLock
	slots      chan struct{}
	mux        *http.ServeMux
}

// newServer serves the storage under root, reading its vault index.
func newServer(root string, l limits) (*server, error) {
	vaults, err := loadIndex(root)
	if err != nil {
		return nil, err
	}
	s := &server{
		root:       root,
		limits:     l,
		changed:    make(chan struct{}),
		generation: randomID(),
		vaults:     vaults,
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

// Every request gets its own deadlines (there are no fixed body timeouts) and
// is never cached. Routing, authentication, and the transfer-slot limit are
// layered on per route in routes.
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
	state   *vaultState // Committed state; nil for a vault without one.
	release func()
	locked  bool
}

func (v *vaultRequest) unlock() {
	if v.locked {
		v.release()
		v.locked = false
	}
}

// vault validates the vault ID, locks it, and looks up its committed state.
func (s *server) vault(next func(http.ResponseWriter, *http.Request, *vaultRequest)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id, 16) {
			http.NotFound(w, r)
			return
		}
		v := &vaultRequest{id: id, release: s.lockVault(id), locked: true}
		defer v.unlock()
		v.state = s.state(id)
		if v.state != nil && v.state.err != nil {
			http.Error(w, "invalid vault metadata", 500)
			return
		}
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
		vaults = append(vaults, vaultInfo{id, state.head()})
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
	// Neither admission, which may prune other vaults' history, nor the
	// network transfer holds this vault.
	v.unlock()
	release, err := s.admit(size + maxHeadBytes)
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
	finish := transferDeadline(maxVault)
	_ = rc.SetWriteDeadline(finish)
	disk := &diskWriter{f: f}
	n, err := copyCiphertext(disk, io.LimitReader(progressReader{r.Body, rc, finish}, size+1))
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
	v.release, v.locked = s.lockVault(id), true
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
	w.Header().Set("ETag", `"`+version+`"`)
	// Release free space and this vault before a slow client reads its reply.
	release()
	v.unlock()
	writeJSON(w, next)
}

func main() {
	showVersion := flag.Bool("version", false, "Print sync server version and protocol as JSON")
	healthCheck := flag.String("health-check", "", "Verify a running local server matches this executable")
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
	s, err := newServer(*root, limits{keep: *keep, minFree: *minFree, maxVaults: *maxVaults})
	if err != nil {
		log.Fatal(err)
	}
	// Body deadlines are per request (see ServeHTTP); headers stay short.
	srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Encrypted vault sync listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
