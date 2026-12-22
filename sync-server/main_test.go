package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Commit and startup logs would drown test and benchmark output.
func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

type gatedReader struct {
	io.Reader
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *gatedReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.entered); <-r.release })
	return r.Reader.Read(p)
}

func await(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("request blocked behind another client's transfer")
	}
}

func TestSlowUploadDoesNotBlockReadsAndRechecksTheBase(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("e", 32)
	base := request(t, h, token, "PUT", path, "*", "initial").Header.Get("ETag")
	body := &gatedReader{Reader: strings.NewReader("slow"), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(body.release)
	req := httptest.NewRequest("PUT", path, body)
	req.ContentLength = 4
	requestHeaders(req, token, base)
	result := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(result, req); close(done) }()
	await(t, body.entered)
	// Both reads and another commit must finish before the slow body resumes.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for _, method := range []string{"HEAD", "PUT"} {
			r := httptest.NewRequest(method, path, strings.NewReader("winner"))
			requestHeaders(r, token, base)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Errorf("%s: %d", method, w.Code)
			}
		}
	}()
	await(t, finished)
	// Let the defer release the body only after testing concurrent progress.
	body.release <- struct{}{}
	await(t, done)
	if result.Code != 412 {
		t.Fatalf("stale upload: %d", result.Code)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != 0 {
		t.Fatalf("leaked free space: %d", s.pending)
	}
}

type interruptedUpload struct{}

func (interruptedUpload) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestInterruptedUploadReleasesQuotaAndRemovesItsStagingFile(t *testing.T) {
	s, _, token := fixture(t)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("c", 32),
		io.MultiReader(strings.NewReader("partial"), interruptedUpload{}))
	r.ContentLength = 100
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("interrupted upload: %d", w.Code)
	}
	if s.pending != 0 {
		t.Fatalf("leaked free space: %d", s.pending)
	}
	files, err := filepath.Glob(filepath.Join(s.root, ".upload-*"))
	if err != nil || len(files) != 0 {
		t.Fatalf("staging files: %v, %v", files, err)
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "vaults"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("uncommitted vault: %v, %v", entries, err)
	}
}

type gatedWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.release })
	return w.ResponseRecorder.Write(p)
}

func TestDownloadSurvivesPruningWithoutBlockingAnotherCommit(t *testing.T) {
	s, h, token := fixture(t)
	s.limits.keep = 1
	path := "/v1/vaults/" + strings.Repeat("f", 32)
	base := request(t, h, token, "PUT", path, "*", "original").Header.Get("ETag")
	w := &gatedWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(w.release)
	r := httptest.NewRequest("GET", path, nil)
	requestHeaders(r, token, "")
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	await(t, w.entered)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		r := httptest.NewRequest("PUT", path, strings.NewReader("replacement"))
		requestHeaders(r, token, base)
		result := httptest.NewRecorder()
		s.ServeHTTP(result, r)
		if result.Code != 200 {
			t.Errorf("commit: %d", result.Code)
		}
	}()
	await(t, finished)
	w.release <- struct{}{}
	await(t, done)
	if snapshotBody(w.Body.Bytes()) != "original" {
		t.Fatalf("download changed: %q", w.Body.String())
	}
}

// skipDurability makes the flushes of commits return at once. Every flush
// is still called in its place (tests count them and inject their
// failures); only the wait for the device goes, so no test depends on how
// fast the disk flushes. Benchmarks keep real flushes unless they ask.
func skipDurability(t testing.TB) {
	file, dir := syncFile, syncDirectory
	syncFile = func(*os.File) error { return nil }
	syncDirectory = func(string) error { return nil }
	t.Cleanup(func() { syncFile, syncDirectory = file, dir })
}

func fixture(t testing.TB) (*server, *httptest.Server, string) {
	t.Helper()
	if _, benchmark := t.(*testing.B); !benchmark {
		skipDurability(t)
	}
	root := t.TempDir()
	for _, d := range []string{"devices", "vaults"} {
		if e := os.Mkdir(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	token := strings.Repeat("a", 64)
	hash := sha256.Sum256([]byte(token))
	if e := os.WriteFile(filepath.Join(root, "devices", hex.EncodeToString(hash[:])+".json"), []byte(`{"name":"test"}`), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := newServer(root, limits{keep: 3, minFree: 0, maxVaults: 1000})
	if e != nil {
		t.Fatal(e)
	}
	// Most tests create many vaults; permits.go's tests check permits.
	s.openCreation = true
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	return s, h, token
}

// restart serves s's storage from a new server, as after a process restart.
func restart(t testing.TB, s *server) *server {
	t.Helper()
	restarted, err := newServer(s.root, s.limits)
	if err != nil {
		t.Fatal(err)
	}
	restarted.openCreation = true
	return restarted
}

// testWriteKey is the write key every test vault is created with.
var testWriteKey = strings.Repeat("7", 64)

func requestHeaders(req *http.Request, token, base string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set(syncAccept, syncFeature)
	if req.Method == "PUT" {
		req.Header.Set(writeKeyHeader, testWriteKey)
	}
	if base == "*" {
		req.Header.Set("If-None-Match", "*")
	} else if base != "" {
		req.Header.Set("If-Match", base)
	}
}

// snapshotBody is the ciphertext of a one-snapshot chain download.
func snapshotBody(body []byte) string {
	if len(body) < 45 || string(body[:5]) != "PMC2\x01" {
		return "<not a snapshot chain>"
	}
	return string(body[45:])
}

func request(t *testing.T, h *httptest.Server, token, method, path, base, body string) *http.Response {
	t.Helper()
	req, e := http.NewRequest(method, h.URL+path, bytes.NewBufferString(body))
	if e != nil {
		t.Fatal(e)
	}
	requestHeaders(req, token, base)
	res, e := h.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}
func TestConditionalUploadsAndRetention(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("b", 32)
	first := request(t, h, token, "PUT", path, "*", "encrypted-one")
	if first.StatusCode != 200 {
		t.Fatal(first.Status)
	}
	version := first.Header.Get("ETag")
	stale := request(t, h, token, "PUT", path, "*", "would-overwrite")
	if stale.StatusCode != 412 {
		t.Fatal(stale.Status)
	}
	for i := 0; i < 5; i++ {
		res := request(t, h, token, "PUT", path, version, fmt.Sprintf("encrypted-next-%d", i))
		if res.StatusCode != 200 {
			t.Fatal(res.Status)
		}
		next := res.Header.Get("ETag")
		if next == version {
			t.Fatal("version reused")
		}
		version = next
	}
	stale = request(t, h, token, "PUT", path, first.Header.Get("ETag"), "stale")
	if stale.StatusCode != 412 {
		t.Fatal(stale.Status)
	}
	current := request(t, h, token, "GET", path, "", "")
	data, _ := io.ReadAll(current.Body)
	if snapshotBody(data) != "encrypted-next-4" {
		t.Fatal(string(data))
	}
	files, e := filepath.Glob(filepath.Join(s.root, "vaults", strings.Repeat("b", 32), "*.vault"))
	if e != nil || len(files) != 3 {
		t.Fatalf("retention: %v %v", files, e)
	}
	// Restarting must retain the durable head/version.
	restarted := restart(t, s)
	state := restarted.state(strings.Repeat("b", 32))
	if state == nil || state.err != nil || `"`+state.head().Version+`"` != version {
		t.Fatalf("restart lost head: %+v", state)
	}
}
func TestAuthenticationRevocationAndPaths(t *testing.T) {
	s, h, token := fixture(t)
	if res := request(t, h, "", "GET", "/v1/vaults", "", ""); res.StatusCode != 401 {
		t.Fatal(res.Status)
	}
	if res := request(t, h, token, "PUT", "/v1/vaults/not-an-id", "*", "encrypted"); res.StatusCode != 404 {
		t.Fatal(res.Status)
	}
	if res := request(t, h, token, "GET", "/v1/vaults", "", ""); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	hash := sha256.Sum256([]byte(token))
	if e := os.Remove(filepath.Join(s.root, "devices", hex.EncodeToString(hash[:])+".json")); e != nil {
		t.Fatal(e)
	}
	if res := request(t, h, token, "GET", "/v1/vaults", "", ""); res.StatusCode != 401 {
		t.Fatal(res.Status)
	}
}
func TestWaitingDownloadsAndFullDisk(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("b", 32)
	first := request(t, h, token, "PUT", path, "*", "encrypted")
	if first.StatusCode != 200 {
		t.Fatal(first.Status)
	}
	done := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest("GET", h.URL+path, nil)
		requestHeaders(req, token, "")
		req.Header.Set("If-None-Match", first.Header.Get("ETag"))
		req.Header.Set("Prefer", "wait=20")
		res, e := h.Client().Do(req)
		if e != nil {
			done <- e.Error()
			return
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		done <- res.Status + " " + snapshotBody(data)
	}()
	eventually(t, s, func() bool { return s.devices[deviceID(token)] != nil })
	res := request(t, h, token, "PUT", path, first.Header.Get("ETag"), "encrypted-next")
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	select {
	case got := <-done:
		if got != "200 OK encrypted-next" {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a commit did not end the wait")
	}
	s.mu.Lock()
	s.limits.minFree = 1 << 62
	s.mu.Unlock()
	res = request(t, h, token, "PUT", "/v1/vaults/"+strings.Repeat("c", 32), "*", "more")
	if res.StatusCode != 507 {
		t.Fatal(res.Status)
	}
	res = request(t, h, token, "GET", "/v1/vaults/"+strings.Repeat("b", 32), "", "")
	if res.StatusCode != 200 {
		t.Fatal("full disk damaged existing vault")
	}
}

func TestOnlyOneConcurrentWriterCanCommitTheSameBase(t *testing.T) {
	_, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("d", 32)
	first := request(t, h, token, "PUT", path, "*", "initial")
	base := first.Header.Get("ETag")
	start := make(chan struct{})
	statuses := make(chan int, 2)
	for _, contents := range []string{"laptop", "desktop"} {
		go func(contents string) {
			<-start
			req, _ := http.NewRequest("PUT", h.URL+path, strings.NewReader(contents))
			requestHeaders(req, token, base)
			res, err := h.Client().Do(req)
			if err != nil {
				statuses <- 0
				return
			}
			defer res.Body.Close()
			statuses <- res.StatusCode
		}(contents)
	}
	close(start)
	one, two := <-statuses, <-statuses
	if !((one == 200 && two == 412) || (one == 412 && two == 200)) {
		t.Fatalf("concurrent writers returned %d and %d", one, two)
	}
}

// Anyone may check the protocol and features; only registered devices see
// the exact build.
func TestHealthRevealsTheBuildOnlyToDevices(t *testing.T) {
	s, h, token := fixture(t)
	health := func(token string) (info serverVersion, raw string) {
		t.Helper()
		res := request(t, h, token, "GET", "/v1/health", "", "")
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || json.Unmarshal(body, &info) != nil {
			t.Fatalf("health: %s %s", res.Status, body)
		}
		return info, string(body)
	}
	anonymous, raw := health("")
	// The random instance ID ties the listener to --health-check's lock file.
	if anonymous != (serverVersion{Protocol: 2, Features: syncFeature, Instance: s.instance}) || strings.Contains(raw, "build") || strings.Contains(raw, "version") {
		t.Fatalf("anonymous health response: %s", raw)
	}
	want := versionInfo()
	want.Instance = s.instance
	if device, _ := health(token); device != want {
		t.Fatalf("device health response: %+v", device)
	}
	if info, _ := health(strings.Repeat("f", 64)); info != anonymous {
		t.Fatalf("unregistered token saw: %+v", info)
	}
	if res := request(t, h, "", "GET", "/v1/vaults", "", ""); res.StatusCode != 401 {
		t.Fatal("health endpoint bypassed vault authorization")
	}
}

// --health-check reads the running build from the data directory's lock,
// which only the owning server holds, and checks that it answers at the URL.
func TestHealthCheckIdentifiesTheServerOwningTheDataDirectory(t *testing.T) {
	s, h, _ := fixture(t)
	if err := healthCheck(s.root, h.URL); err == nil || !strings.Contains(err.Error(), "no sync server data") {
		t.Fatalf("without a server lock: %v", err)
	}
	lock, err := claimDataDir(s.root, s.instance)
	if err != nil {
		t.Fatal(err)
	}
	if err := healthCheck(s.root, h.URL); err != nil {
		t.Fatalf("running server: %v", err)
	}
	if _, err := claimDataDir(s.root, randomID()); err == nil {
		t.Fatal("a second server claimed the data directory")
	}
	if err := healthCheck(s.root, "http://example.com"); err == nil {
		t.Fatal("non-loopback health check")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, serverVersion{Protocol: 2})
	}))
	defer other.Close()
	if err := healthCheck(s.root, other.URL); err == nil {
		t.Fatal("accepted a different server at the URL")
	}
	// Another listener of the same build and protocol (say, an old process
	// still bound to the port) is not the server owning this directory.
	_, elsewhere, _ := fixture(t)
	if err := healthCheck(s.root, elsewhere.URL); err == nil || !strings.Contains(err.Error(), "not the one running") {
		t.Fatalf("accepted another listener of the same build: %v", err)
	}
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, versionInfo())
	}))
	defer impostor.Close()
	if err := healthCheck(s.root, impostor.URL); err == nil {
		t.Fatal("accepted a listener without this process's instance ID")
	}
	previous := buildID
	buildID = "other"
	err = healthCheck(s.root, h.URL)
	buildID = previous
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("different build: %v", err)
	}
	lock.Close() // The server stopped.
	if err := healthCheck(s.root, h.URL); err == nil || !strings.Contains(err.Error(), "no running sync server") {
		t.Fatalf("stopped server: %v", err)
	}
}

// Every commit is logged with the device credential that made it.
func TestCommitsLogTheirDevice(t *testing.T) {
	s, _, token := fixture(t)
	var buffer bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(previous) })
	id := strings.Repeat("c", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 1000)))
	head := etag(deltaPut(s, token, id, base, "delta"))
	device := deviceID(token)
	for _, want := range []string{
		"commit vault=" + id + " version=" + unquote(base) + " snapshot bytes=1000 device=" + device,
		"commit vault=" + id + " version=" + unquote(head) + " delta bytes=139 device=" + device,
	} {
		if !strings.Contains(buffer.String(), want) {
			t.Fatalf("log lacks %q:\n%s", want, buffer.String())
		}
	}
}

func TestVaultLocksDoNotSerializeUnrelatedVaults(t *testing.T) {
	s, h, token := fixture(t)
	blockedID := strings.Repeat("a", 32)
	other := "/v1/vaults/" + strings.Repeat("b", 32)
	if w := request(t, h, token, "PUT", other, "*", "other"); w.StatusCode != 200 {
		t.Fatal(w.StatusCode)
	}
	release, err := s.lockVault(context.Background(), blockedID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest("HEAD", other, nil)
		requestHeaders(r, token, "")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Errorf("unrelated HEAD: %d", w.Code)
		}
	}()
	await(t, done)
	release()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.vaultLocks) != 0 {
		t.Fatal("idle lock entries retained")
	}
}

// Every parallel worker edits a different vault through the real HTTP handler.
func BenchmarkConcurrentSync(b *testing.B) {
	for _, vaults := range []int{1, 100, 1000} {
		b.Run(fmt.Sprintf("stored-%d", vaults), func(b *testing.B) {
			s, _, token := fixture(b)
			s.limits.maxVaults = 1 << 20
			for i := 0; i < vaults; i++ {
				if w := localPut(s, token, fmt.Sprintf("%032x", i+1), "*", "synthetic ciphertext"); w.Code != 200 {
					b.Fatal(w.Code)
				}
			}
			s = restart(b, s) // Startup reads every stored vault into the index.
			s.limits.maxVaults = 1 << 20
			s.slots = make(chan struct{}, 4096)
			s.deviceTransfers = 4096
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				path := "/v1/vaults/" + randomID()
				base := "*"
				for pb.Next() {
					r := httptest.NewRequest("PUT", path, strings.NewReader(strings.Repeat("x", 1024)))
					requestHeaders(r, token, base)
					w := httptest.NewRecorder()
					s.ServeHTTP(w, r)
					if w.Code != 200 {
						b.Errorf("upload: %d", w.Code)
						return
					}
					base = w.Header().Get("ETag")
				}
			})
		})
	}
}

type gatedResponse struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	release chan struct{}
}

func (w *gatedResponse) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return w.ResponseRecorder.Write(p)
}
func TestSlowCommitResponseDoesNotHoldVaultOrSpace(t *testing.T) {
	s, _, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("f", 32)
	w := &gatedResponse{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	defer close(w.release)
	r := httptest.NewRequest("PUT", path, strings.NewReader("synthetic ciphertext"))
	requestHeaders(r, token, "*")
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	await(t, w.entered)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		head := httptest.NewRequest("HEAD", path, nil)
		requestHeaders(head, token, "")
		response := httptest.NewRecorder()
		s.ServeHTTP(response, head)
		if response.Code != 200 {
			t.Errorf("HEAD: %d", response.Code)
		}
	}()
	await(t, readDone)
	s.mu.Lock()
	pending := s.pending
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("response holds free space: %d", pending)
	}
	w.release <- struct{}{}
	await(t, done)
}

func TestUploadFailuresReportTheirCause(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("c", 32)
	r := httptest.NewRequest("PUT", path, strings.NewReader("small"))
	r.ContentLength = maxVault + 1
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("oversized upload: %d", w.Code)
	}
	r = httptest.NewRequest("PUT", path, io.MultiReader(strings.NewReader("unsized")))
	requestHeaders(r, token, "*")
	w = httptest.NewRecorder()
	if s.ServeHTTP(w, r); w.Code != 411 {
		t.Fatalf("upload without Content-Length: %d", w.Code)
	}
	if res := request(t, h, token, "PUT", path, "*", ""); res.StatusCode != 400 {
		t.Fatalf("empty upload: %s", res.Status)
	}
	s.mu.Lock()
	s.limits.minFree = 1 << 62
	s.mu.Unlock()
	if res := request(t, h, token, "PUT", path, "*", strings.Repeat("x", 2048)); res.StatusCode != 507 {
		t.Fatalf("full disk: %s", res.Status)
	}
	if s.pending != 0 {
		t.Fatalf("leaked free space: %d", s.pending)
	}
	full := &os.PathError{Op: "write", Path: "upload", Err: syscall.ENOSPC}
	for _, c := range []struct {
		disk, read error
		code       int
	}{
		{full, full, 507},
		{syscall.EDQUOT, syscall.EDQUOT, 507},
		{syscall.EIO, syscall.EIO, 500},
		{nil, fmt.Errorf("read: %w", os.ErrDeadlineExceeded), 408},
		{nil, io.ErrUnexpectedEOF, 400},
	} {
		if code, _ := uploadFailure(c.disk, c.read); code != c.code {
			t.Errorf("%v/%v: %d, want %d", c.disk, c.read, code, c.code)
		}
	}
}

func TestConditionalDownloadReturnsNotModified(t *testing.T) {
	_, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("d", 32)
	if res := request(t, h, token, "PUT", path, "*", "encrypted"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	head := request(t, h, token, "HEAD", path, "", "")
	version := head.Header.Get("ETag")
	get := func(tag string) *http.Response {
		req, _ := http.NewRequest("GET", h.URL+path, nil)
		requestHeaders(req, token, "")
		req.Header.Set("If-None-Match", tag)
		res, err := h.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}
	if res := get(version); res.StatusCode != 304 {
		t.Fatalf("current version: %s", res.Status)
	}
	res := get(`"` + strings.Repeat("0", 32) + `"`)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || snapshotBody(body) != "encrypted" || res.Header.Get("ETag") != version {
		t.Fatalf("changed version: %s %q", res.Status, body)
	}
}

// trickle writes chunks with pauses, then optionally stalls until released.
func trickle(w *io.PipeWriter, chunks int, pause time.Duration, stall <-chan struct{}) {
	for i := 0; i < chunks; i++ {
		if _, err := w.Write([]byte("chunk")); err != nil {
			return
		}
		time.Sleep(pause)
	}
	if stall != nil {
		<-stall
	}
	w.Close()
}

func TestTransfersExtendDeadlinesOnlyWhileMakingProgress(t *testing.T) {
	// Trickling 50 bytes/s keeps a 10 bytes/s floor.
	previous, previousIdle, previousRate := requestTimeout, transferIdle, minTransferRate
	requestTimeout, transferIdle, minTransferRate = 300*time.Millisecond, 300*time.Millisecond, 10
	t.Cleanup(func() { requestTimeout, transferIdle, minTransferRate = previous, previousIdle, previousRate })
	s, h, token := fixture(t)
	put := func(id string, body io.Reader) (*http.Response, error) {
		req, _ := http.NewRequest("PUT", h.URL+"/v1/vaults/"+strings.Repeat(id, 32), body)
		req.ContentLength = 10 * int64(len("chunk"))
		requestHeaders(req, token, "*")
		return h.Client().Do(req)
	}
	// Slower in total than any fixed deadline, but never idle for long.
	reader, writer := io.Pipe()
	go trickle(writer, 10, 100*time.Millisecond, nil)
	res, err := put("e", reader)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("progressing upload: %v %v", res, err)
	}
	res.Body.Close()
	// A stalled body is cut off by the idle deadline and commits nothing.
	reader, writer = io.Pipe()
	release := make(chan struct{})
	defer close(release)
	go trickle(writer, 1, 0, release)
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, err := put("f", reader)
		if err == nil {
			defer res.Body.Close()
			if res.StatusCode != 408 {
				t.Errorf("stalled upload: %s", res.Status)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stalled upload was not timed out")
	}
	if _, err := os.Stat(filepath.Join(s.root, "vaults", strings.Repeat("f", 32))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stalled upload committed: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != 0 {
		t.Fatalf("leaked free space: %d", s.pending)
	}
}

// A commit whose disk flushes outlast the whole request deadline still
// delivers its acknowledgement: the reply's deadline starts with the reply,
// so a committed upload never loses its reply to time spent on the disk.
func TestACommitSlowerThanTheRequestDeadlineKeepsItsReply(t *testing.T) {
	previous := requestTimeout
	requestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { requestTimeout = previous })
	s, h, token := fixture(t)
	id := strings.Repeat("e", 32)
	path := "/v1/vaults/" + id
	anchor := request(t, h, token, "PUT", path, "*", strings.Repeat("x", 4000)).Header.Get("ETag")
	flush := syncFile
	syncFile = func(f *os.File) error { time.Sleep(2 * requestTimeout); return flush(f) }
	t.Cleanup(func() { syncFile = flush })
	uploads := []struct{ name, path, base, body string }{
		{"delta", path + "/delta", anchor, string(deltaRecord(id, 1, anchor, anchor, nil, "slow delta"))},
		{"blob", path + "/blobs/" + blobID(1), "", sealedBlob("slow blob")},
		{"snapshot", path, "", strings.Repeat("y", 4000)},
	}
	for _, upload := range uploads {
		base := upload.base
		if upload.name == "snapshot" {
			base = `"` + s.state(id).head().Version + `"`
		}
		start := time.Now()
		res := request(t, h, token, "PUT", upload.path, base, upload.body)
		if res.StatusCode/100 != 2 {
			t.Fatalf("%s: %s", upload.name, res.Status)
		}
		if _, err := io.ReadAll(res.Body); err != nil {
			t.Fatalf("%s reply cut off after %v: %v", upload.name, time.Since(start), err)
		}
	}
	syncFile = flush
	checkStorage(t, s)
}

// Startup removes staging files, and a vault directory holding nothing
// else; a directory with a snapshot but no head stays (headless_test.go).
func TestStartupRemovesAbandonedFirstCommitsAndStagingFiles(t *testing.T) {
	s, h, token := fixture(t)
	committed := strings.Repeat("a", 32)
	res := request(t, h, token, "PUT", "/v1/vaults/"+committed, "*", "kept")
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	staged := filepath.Join(s.root, "vaults", strings.Repeat("b", 32))
	empty := filepath.Join(s.root, "vaults", strings.Repeat("c", 32))
	orphan := filepath.Join(s.root, "vaults", strings.Repeat("d", 32), "orphan.vault")
	for _, dir := range []string{staged, empty, filepath.Dir(orphan)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	stale := filepath.Join(s.root, "vaults", committed, ".pending-123")
	for _, file := range []string{filepath.Join(staged, ".pending-456"), stale, orphan} {
		if err := os.WriteFile(file, []byte("abandoned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := startupCleanup(s.root); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{staged, empty, stale} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s kept: %v", gone, err)
		}
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("snapshot of a headless vault removed: %v", err)
	}
	if got := request(t, h, token, "GET", "/v1/vaults/"+committed, "", ""); got.StatusCode != 200 {
		t.Fatal("committed vault removed")
	}
}

// A head that is renamed into place is served at once, even if flushing its
// directory fails afterwards; long-polling clients must still be told.
func TestVisibleButUnflushedHeadStillNotifiesListeners(t *testing.T) {
	s, h, token := fixture(t)
	id := strings.Repeat("9", 32)
	path := "/v1/vaults/" + id
	first := request(t, h, token, "PUT", path, "*", "encrypted-one")
	if first.StatusCode != 200 {
		t.Fatal(first.Status)
	}
	vaultDir := filepath.Join(s.root, "vaults", id)
	flush := syncDirectory
	syncDirectory = func(dir string) error {
		if dir == vaultDir {
			return syscall.EIO
		}
		return flush(dir)
	}
	t.Cleanup(func() { syncDirectory = flush })
	waiting := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("GET", h.URL+path, nil)
		requestHeaders(req, token, "")
		req.Header.Set("If-None-Match", first.Header.Get("ETag"))
		req.Header.Set("Prefer", "wait=20")
		res, e := h.Client().Do(req)
		if e != nil {
			waiting <- 0
			return
		}
		res.Body.Close()
		waiting <- res.StatusCode
	}()
	eventually(t, s, func() bool { return s.devices[deviceID(token)] != nil })
	uncertain := request(t, h, token, "PUT", path, first.Header.Get("ETag"), "encrypted-two")
	if uncertain.StatusCode != 500 {
		t.Fatal(uncertain.Status)
	}
	syncDirectory = flush
	current := request(t, h, token, "GET", path, "", "")
	if data, _ := io.ReadAll(current.Body); snapshotBody(data) != "encrypted-two" {
		t.Fatalf("head not replaced: %q", data)
	}
	select {
	case code := <-waiting:
		if code != 200 {
			t.Fatalf("waiting download: %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiting downloads not woken")
	}
	s.mu.Lock()
	pending := s.pending
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("free space still held: %d", pending)
	}
	checkIndex(t, s)
}
