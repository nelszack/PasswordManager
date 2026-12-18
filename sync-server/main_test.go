package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	if s.reserved != 0 {
		t.Fatalf("leaked reservation: %d", s.reserved)
	}
}

func TestConcurrentUploadsReserveAndReleaseQuota(t *testing.T) {
	s, _, token := fixture(t)
	s.budget = 128
	body := &gatedReader{Reader: strings.NewReader("small"), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(body.release)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("a", 32), body)
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	await(t, body.entered)
	second := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("b", 32), strings.NewReader("other"))
	requestHeaders(second, token, "*")
	denied := httptest.NewRecorder()
	finished := make(chan struct{})
	go func() { s.ServeHTTP(denied, second); close(finished) }()
	await(t, finished)
	if denied.Code != 507 {
		t.Fatalf("unreserved quota: %d", denied.Code)
	}
	body.release <- struct{}{}
	await(t, done)
	if w.Code != 200 {
		t.Fatalf("upload: %d", w.Code)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved != 0 {
		t.Fatalf("leaked reservation: %d", s.reserved)
	}
}

type interruptedUpload struct{}

func (interruptedUpload) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestInterruptedUploadReleasesQuotaAndRemovesItsStagingFile(t *testing.T) {
	s, _, token := fixture(t)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("c", 32),
		io.MultiReader(strings.NewReader("partial"), interruptedUpload{}))
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("interrupted upload: %d", w.Code)
	}
	if s.reserved != 0 {
		t.Fatalf("leaked reservation: %d", s.reserved)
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
	s.keep = 1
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

func fixture(t testing.TB) (*server, *httptest.Server, string) {
	t.Helper()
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
	s, e := newServer(root, 256<<20, 3)
	if e != nil {
		t.Fatal(e)
	}
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	return s, h, token
}

// restart serves s's storage from a new server, as after a process restart.
func restart(t testing.TB, s *server) *server {
	t.Helper()
	restarted, err := newServer(s.root, s.budget, s.keep)
	if err != nil {
		t.Fatal(err)
	}
	return restarted
}

func requestHeaders(req *http.Request, token, base string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set(chainAccept, chainFeature)
	if base == "*" {
		req.Header.Set("If-None-Match", "*")
	} else if base != "" {
		req.Header.Set("If-Match", base)
	}
}

// snapshotBody is the ciphertext of a one-snapshot chain download.
func snapshotBody(body []byte) string {
	if len(body) < 29 || string(body[:5]) != "PMC1\x01" {
		return "<not a snapshot chain>"
	}
	return string(body[29:])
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
		res := request(t, h, token, "PUT", path, version, "encrypted-next")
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
	if snapshotBody(data) != "encrypted-next" {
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
func TestNotificationsAndQuota(t *testing.T) {
	s, h, token := fixture(t)
	s.mu.Lock()
	generation := s.generation
	s.mu.Unlock()
	done := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest("GET", h.URL+"/v1/events?since="+generation, nil)
		requestHeaders(req, token, "")
		res, e := h.Client().Do(req)
		if e != nil {
			done <- e.Error()
			return
		}
		defer res.Body.Close()
		var v map[string]string
		e = json.NewDecoder(res.Body).Decode(&v)
		if e != nil {
			done <- e.Error()
			return
		}
		done <- v["generation"]
	}()
	res := request(t, h, token, "PUT", "/v1/vaults/"+strings.Repeat("b", 32), "*", "encrypted")
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	select {
	case next := <-done:
		if next == generation || !validID(next, 16) {
			t.Fatal(next)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("notification did not wake")
	}
	s.mu.Lock()
	s.budget = 1
	s.mu.Unlock()
	res = request(t, h, token, "PUT", "/v1/vaults/"+strings.Repeat("c", 32), "*", "more")
	if res.StatusCode != 507 {
		t.Fatal(res.Status)
	}
	res = request(t, h, token, "GET", "/v1/vaults/"+strings.Repeat("b", 32), "", "")
	if res.StatusCode != 200 {
		t.Fatal("quota damaged existing vault")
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

func TestHealthReportsProtocolAndBuildWithoutExposingVaults(t *testing.T) {
	_, h, _ := fixture(t)
	res := request(t, h, "", "GET", "/v1/health", "", "")
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	var info serverVersion
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info != versionInfo() {
		t.Fatalf("unexpected health response: %+v", info)
	}
	res = request(t, h, "", "GET", "/v1/vaults", "", "")
	if res.StatusCode != 401 {
		t.Fatal("health endpoint bypassed vault authorization")
	}
}

func TestVaultLocksDoNotSerializeUnrelatedVaults(t *testing.T) {
	s, h, token := fixture(t)
	blockedID := strings.Repeat("a", 32)
	other := "/v1/vaults/" + strings.Repeat("b", 32)
	if w := request(t, h, token, "PUT", other, "*", "other"); w.StatusCode != 200 {
		t.Fatal(w.StatusCode)
	}
	release := sync.OnceFunc(s.lockVault(blockedID))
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

func TestStorageAccountingMatchesRetentionAndRestart(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("c", 32)
	version := "*"
	for i := 0; i < 7; i++ {
		w := request(t, h, token, "PUT", path, version, strings.Repeat("ciphertext", i+1))
		if w.StatusCode != 200 {
			t.Fatal(w.StatusCode)
		}
		version = w.Header.Get("ETag")
		actual, err := directoryUsage(filepath.Join(s.root, "vaults"))
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		used, reserved := s.used, s.reserved
		s.mu.Unlock()
		if used != actual || reserved != 0 {
			t.Fatalf("accounted %d, actual %d, reserved %d", used, actual, reserved)
		}
	}
	restarted := restart(t, s)
	if restarted.used != s.used {
		t.Fatal("restart did not reconstruct usage")
	}
}

func TestQuotaCountsOrphanSnapshotsOnStartup(t *testing.T) {
	s, _, token := fixture(t)
	dir := filepath.Join(s.root, "vaults", strings.Repeat("d", 32))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orphan.vault"), []byte(strings.Repeat("x", 128)), 0600); err != nil {
		t.Fatal(err)
	}
	// Usage is reconstructed when the server starts.
	s, err := newServer(s.root, 128+maxHeadBytes, s.keep)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("e", 32), strings.NewReader("new"))
	requestHeaders(r, token, "*")
	s.ServeHTTP(w, r)
	if w.Code != 507 {
		t.Fatalf("orphan not counted: %d", w.Code)
	}
}

// Every parallel worker edits a different vault through the real HTTP handler.
func BenchmarkConcurrentSync(b *testing.B) {
	for _, vaults := range []int{1, 100, 1000} {
		b.Run(fmt.Sprintf("stored-%d", vaults), func(b *testing.B) {
			s, _, token := fixture(b)
			for i := 0; i < vaults; i++ {
				dir := filepath.Join(s.root, "vaults", fmt.Sprintf("%032x", i+1))
				if err := os.MkdirAll(dir, 0700); err != nil {
					b.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "retained.vault"), []byte("synthetic ciphertext"), 0600); err != nil {
					b.Fatal(err)
				}
			}
			s, err := newServer(s.root, 1<<40, s.keep)
			if err != nil {
				b.Fatal(err)
			}
			s.slots = make(chan struct{}, 4096)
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
func TestSlowCommitResponseDoesNotHoldVaultOrQuota(t *testing.T) {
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
	reserved := s.reserved
	s.mu.Unlock()
	if reserved != 0 {
		t.Fatalf("response retains quota: %d", reserved)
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
	s.mu.Lock()
	s.budget = 1024
	s.mu.Unlock()
	if res := request(t, h, token, "PUT", path, "*", strings.Repeat("x", 2048)); res.StatusCode != 507 {
		t.Fatalf("quota: %s", res.Status)
	}
	if res := request(t, h, token, "PUT", path, "*", ""); res.StatusCode != 400 {
		t.Fatalf("empty upload: %s", res.Status)
	}
	if s.reserved != 0 {
		t.Fatalf("leaked reservation: %d", s.reserved)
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
	previous, previousIdle := requestTimeout, transferIdle
	requestTimeout, transferIdle = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { requestTimeout, transferIdle = previous, previousIdle })
	s, h, token := fixture(t)
	put := func(id string, body io.Reader) (*http.Response, error) {
		req, _ := http.NewRequest("PUT", h.URL+"/v1/vaults/"+strings.Repeat(id, 32), body)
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
	if s.reserved != 0 {
		t.Fatalf("leaked reservation: %d", s.reserved)
	}
}

func TestRetainedHistoryYieldsToANewUploadButCurrentNeverDoes(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("f", 32)
	body := strings.Repeat("x", 100)
	version := "*"
	for i := 0; i < 3; i++ {
		res := request(t, h, token, "PUT", path, version, body)
		if res.StatusCode != 200 {
			t.Fatal(res.Status)
		}
		version = res.Header.Get("ETag")
	}
	// Three retained copies fill the budget; the fourth upload must still fit.
	s.mu.Lock()
	s.budget = s.used + maxHeadBytes + 50
	s.keep = 1 // Afterwards only the current snapshot remains.
	s.mu.Unlock()
	res := request(t, h, token, "PUT", path, version, body)
	if res.StatusCode != 200 {
		t.Fatalf("history blocked upload: %s", res.Status)
	}
	version = res.Header.Get("ETag")
	actual, err := directoryUsage(filepath.Join(s.root, "vaults"))
	s.mu.Lock()
	used, reserved, budget := s.used, s.reserved, s.budget
	s.mu.Unlock()
	if err != nil || used != actual || reserved != 0 || used > budget {
		t.Fatalf("accounting: used %d actual %d reserved %d budget %d (%v)", used, actual, reserved, budget, err)
	}
	// Only the current snapshot remains, and it is never reclaimed.
	s.mu.Lock()
	s.budget = s.used + maxHeadBytes + 10
	s.mu.Unlock()
	if res := request(t, h, token, "PUT", path, version, body); res.StatusCode != 507 {
		t.Fatalf("current snapshot reclaimed: %s", res.Status)
	}
	current := request(t, h, token, "GET", path, "", "")
	if data, _ := io.ReadAll(current.Body); current.StatusCode != 200 || snapshotBody(data) != body {
		t.Fatal("current snapshot damaged")
	}
}

func TestStartupRemovesAbandonedFirstCommitsAndStagingFiles(t *testing.T) {
	s, h, token := fixture(t)
	committed := strings.Repeat("a", 32)
	res := request(t, h, token, "PUT", "/v1/vaults/"+committed, "*", "kept")
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	headless := filepath.Join(s.root, "vaults", strings.Repeat("b", 32))
	if err := os.MkdirAll(headless, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(s.root, "vaults", committed, ".pending-123")
	for _, file := range []string{filepath.Join(headless, "orphan.vault"), stale} {
		if err := os.WriteFile(file, []byte("abandoned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeAbandoned(s.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(headless); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("headless vault kept: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging file kept: %v", err)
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
	s.mu.Lock()
	generation := s.generation
	s.mu.Unlock()
	uncertain := request(t, h, token, "PUT", path, first.Header.Get("ETag"), "encrypted-two")
	if uncertain.StatusCode != 500 {
		t.Fatal(uncertain.Status)
	}
	syncDirectory = flush
	current := request(t, h, token, "GET", path, "", "")
	if data, _ := io.ReadAll(current.Body); snapshotBody(data) != "encrypted-two" {
		t.Fatalf("head not replaced: %q", data)
	}
	events := request(t, h, token, "GET", "/v1/events?since="+generation, "", "")
	var reply map[string]string
	if err := json.NewDecoder(events.Body).Decode(&reply); err != nil || reply["generation"] == generation {
		t.Fatalf("listeners not notified: %v %v", reply, err)
	}
	s.mu.Lock()
	reserved := s.reserved
	s.mu.Unlock()
	if reserved != 0 {
		t.Fatalf("reservation kept: %d", reserved)
	}
	checkIndex(t, s)
}

func TestReservationSettlesOnce(t *testing.T) {
	s, _, _ := fixture(t)
	dir := filepath.Join(s.root, "vaults", strings.Repeat("8", 32))
	s.mu.Lock()
	unused := s.reserve(100)
	tracked := s.reserve(100)
	s.mu.Unlock()
	unused.settle()
	unused.settle()
	if err := tracked.tracking(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.vault"), []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	tracked.settle()
	tracked.settle()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved != 0 || s.used != 5 {
		t.Fatalf("reserved %d used %d", s.reserved, s.used)
	}
}
