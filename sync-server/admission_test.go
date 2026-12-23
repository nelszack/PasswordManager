package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// addDevice registers another device credential and returns its token.
func addDevice(t *testing.T, s *server) string {
	t.Helper()
	token := randomID() + randomID()
	digest := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(s.root, "devices", hex.EncodeToString(digest[:])+".json"), []byte(`{"name":"other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return token
}

func deviceID(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// eventually waits for cond, which reads server state under s.mu.
func eventually(t *testing.T, s *server, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		ok := cond()
		s.mu.Unlock()
		if ok {
			return
		}
	}
	t.Fatal("condition not reached")
}

// A client that sends a byte now and then is never idle, but falls below the
// minimum average rate and loses its slot after the grace period instead of
// holding it until a cap sized for the largest vault.
func TestTricklingUploadIsCutOffAtTheMinimumRate(t *testing.T) {
	previous, previousIdle, previousRate := requestTimeout, transferIdle, minTransferRate
	requestTimeout, transferIdle, minTransferRate = 200*time.Millisecond, 5*time.Second, 1000
	t.Cleanup(func() { requestTimeout, transferIdle, minTransferRate = previous, previousIdle, previousRate })
	s, h, token := fixture(t)
	reader, writer := io.Pipe()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer writer.Close()
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				if _, err := writer.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()
	req, _ := http.NewRequest("PUT", h.URL+"/v1/vaults/"+strings.Repeat("a", 32), reader)
	req.ContentLength = 100_000 // Due within 200 ms + 100 s at 1000 bytes/s.
	requestHeaders(req, token, "*")
	start := time.Now()
	if res, err := h.Client().Do(req); err == nil {
		res.Body.Close()
		if res.StatusCode != 408 {
			t.Fatalf("trickling upload: %s", res.Status)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("trickling upload held its slot for %v", elapsed)
	}
	eventually(t, s, func() bool { return len(s.devices) == 0 && len(s.slots) == 0 && s.pending == 0 })
	if _, err := os.Stat(filepath.Join(s.root, "vaults", strings.Repeat("a", 32))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trickled upload committed: %v", err)
	}
}

// gatedPut starts an upload whose body blocks until released.
func gatedPut(t *testing.T, s *server, token, id string) (release func() *httptest.ResponseRecorder) {
	t.Helper()
	body := &gatedReader{Reader: strings.NewReader("held"), entered: make(chan struct{}), release: make(chan struct{})}
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id, body)
	r.ContentLength = 4
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	await(t, body.entered)
	return func() *httptest.ResponseRecorder {
		close(body.release)
		await(t, done)
		return w
	}
}

// One credential holds at most deviceTransfers of the server's transfer
// slots; metadata requests need none.
func TestDeviceTransferLimit(t *testing.T) {
	s, _, token := fixture(t)
	other := addDevice(t, s)
	known := etag(localPut(s, token, strings.Repeat("0", 32), "*", "stored"))
	s.slots = make(chan struct{}, 3)
	first := gatedPut(t, s, token, strings.Repeat("1", 32))
	second := gatedPut(t, s, token, strings.Repeat("2", 32))
	w := localPut(s, token, strings.Repeat("3", 32), "*", "third")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("third transfer of one device: %d", w.Code)
	}
	if w := chainGet(s, token, strings.Repeat("0", 32), ""); w.Code != 429 {
		t.Fatalf("download past the device limit: %d", w.Code)
	}
	// Cheap requests take no slot.
	if w := chainGet(s, token, strings.Repeat("0", 32), known); w.Code != 304 {
		t.Fatalf("conditional download: %d", w.Code)
	}
	head := httptest.NewRequest("HEAD", "/v1/vaults/"+strings.Repeat("0", 32), nil)
	requestHeaders(head, token, "")
	w = httptest.NewRecorder()
	if s.ServeHTTP(w, head); w.Code != 200 {
		t.Fatalf("HEAD: %d", w.Code)
	}
	// Other devices still get the remaining slot; then the server is busy.
	third := gatedPut(t, s, other, strings.Repeat("4", 32))
	if w := localPut(s, addDevice(t, s), strings.Repeat("5", 32), "*", "fourth"); w.Code != 503 {
		t.Fatalf("transfer past the server's slots: %d", w.Code)
	}
	for _, release := range []func() *httptest.ResponseRecorder{first, second, third} {
		if w := release(); w.Code != 200 {
			t.Fatalf("held upload: %d", w.Code)
		}
	}
	if w := localPut(s, token, strings.Repeat("3", 32), "*", "third"); w.Code != 200 {
		t.Fatalf("after release: %d", w.Code)
	}
	if len(s.devices) != 0 || len(s.slots) != 0 {
		t.Fatalf("admission leaked: %v, %d slots", s.devices, len(s.slots))
	}
}

// One credential holds at most deviceWaits waiting downloads; a cancelled
// wait gives its place back at once. A wait for another vault is never
// replaced (wait_test.go covers replacement within one vault).
func TestDeviceWaitLimit(t *testing.T) {
	s, h, token := fixture(t)
	other := addDevice(t, s)
	paths := []string{"/v1/vaults/" + strings.Repeat("6", 32), "/v1/vaults/" + strings.Repeat("7", 32), "/v1/vaults/" + strings.Repeat("8", 32)}
	versions := map[string]string{}
	for _, path := range paths {
		first := request(t, h, token, "PUT", path, "*", "first")
		if first.StatusCode != 200 {
			t.Fatal(first.Status)
		}
		versions[path] = first.Header.Get("ETag")
	}
	poll := func(ctx context.Context, token, path string) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, "GET", h.URL+path, nil)
		requestHeaders(req, token, "")
		req.Header.Set("If-None-Match", versions[path])
		req.Header.Set("Prefer", "wait=20")
		res, err := h.Client().Do(req)
		if err != nil {
			return nil
		}
		res.Body.Close()
		return res
	}
	results := make(chan *http.Response, 3)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { results <- poll(ctx, token, paths[0]) }()
	go func() { results <- poll(context.Background(), token, paths[1]) }()
	go func() { results <- poll(context.Background(), other, paths[1]) }()
	eventually(t, s, func() bool {
		return s.devices[deviceID(token)] != nil && len(s.devices[deviceID(token)].waits) == 2 &&
			s.devices[deviceID(other)] != nil
	})
	if res := poll(context.Background(), token, paths[2]); res == nil || res.StatusCode != 429 {
		t.Fatalf("third wait of one device: %v", res)
	}
	// Cancelling a wait frees its place.
	cancel()
	if res := <-results; res != nil {
		t.Fatalf("cancelled wait answered: %v", res.Status)
	}
	eventually(t, s, func() bool { return len(s.devices[deviceID(token)].waits) == 1 })
	// Without a matching version nothing waits, so nothing is limited.
	if res := request(t, h, token, "GET", paths[1], "", ""); res.StatusCode != 200 {
		t.Fatalf("download: %s", res.Status)
	}
	if res := request(t, h, token, "PUT", paths[1], versions[paths[1]], "wake"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	for i := 0; i < 2; i++ {
		if res := <-results; res == nil || res.StatusCode != 200 {
			t.Fatalf("woken wait: %v", res)
		}
	}
	eventually(t, s, func() bool { return len(s.devices) == 0 })
}

// A wait that sees no commit ends with 304 after the requested time, which
// the server caps at maxWait.
func TestWaitTimesOutWithNotModified(t *testing.T) {
	if got := requestedWait(&http.Request{Header: http.Header{"Prefer": {"respond-async, wait=600"}}}); got != maxWait {
		t.Fatalf("uncapped wait: %v", got)
	}
	if got := requestedWait(&http.Request{Header: http.Header{"Prefer": {"wait=abc"}}}); got != 0 {
		t.Fatalf("invalid wait: %v", got)
	}
	_, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("5", 32)
	first := request(t, h, token, "PUT", path, "*", "first")
	req, _ := http.NewRequest("GET", h.URL+path, nil)
	requestHeaders(req, token, "")
	req.Header.Set("If-None-Match", first.Header.Get("ETag"))
	req.Header.Set("Prefer", "wait=1")
	started := time.Now()
	res, err := h.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 304 || time.Since(started) < time.Second || res.Header.Get("Preference-Applied") != "wait=1" {
		t.Fatalf("%s after %v", res.Status, time.Since(started))
	}
}

// While a slow commit holds a vault, requests for it never queue without
// bound: metadata is answered from the index without the lock, transfers
// are admitted (per device, per server) before they wait for it, and a
// cancelled or timed-out wait leaves the queue at once.
// A slow commit, also a vault's first, queues only admitted transfers: a
// full download of a vault whose creation is in progress is admitted before
// it waits for that commit.
func TestSlowCommitQueuesOnlyAdmittedTransfers(t *testing.T) {
	for _, creation := range []bool{false, true} {
		name := "update"
		if creation {
			name = "creation"
		}
		t.Run(name, func(t *testing.T) { slowCommitQueuesOnlyAdmittedTransfers(t, creation) })
	}
}

func slowCommitQueuesOnlyAdmittedTransfers(t *testing.T, creation bool) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	base := "*"
	if !creation {
		base = etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
	}
	// The commit below stalls in its fsync while holding the vault lock.
	entered, release := make(chan struct{}), make(chan struct{})
	flush := syncFile
	var once sync.Once
	syncFile = func(f *os.File) error { once.Do(func() { close(entered); <-release }); return flush(f) }
	t.Cleanup(func() { syncFile = flush })
	committed := make(chan *httptest.ResponseRecorder, 1)
	go func() { committed <- localPut(s, token, id, base, "slow commit") }()
	await(t, entered)
	waiters := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		if lock := s.vaultLocks[id]; lock != nil {
			return lock.refs - 1 // Minus the committing holder.
		}
		return 0
	}
	// Metadata needs no lock: HEAD, 304 and listing answer at once.
	head := httptest.NewRequest("HEAD", "/v1/vaults/"+id, nil)
	requestHeaders(head, token, "")
	w := httptest.NewRecorder()
	if s.ServeHTTP(w, head); creation && w.Code != 404 || !creation && (w.Code != 200 || etag(w) != base) {
		t.Fatalf("HEAD during a commit: %d %s", w.Code, etag(w))
	}
	if !creation {
		if w := chainGet(s, token, id, base); w.Code != 304 {
			t.Fatalf("conditional GET during a commit: %d", w.Code)
		}
	}
	// 24 downloads and uploads from one device: the commit holds one of its
	// two transfer slots, so one more waits and the rest are refused.
	ctx, cancel := context.WithCancel(context.Background())
	codes := make(chan int, 24)
	for i := 0; i < 24; i++ {
		go func(i int) {
			var r *http.Request
			if i%2 == 0 {
				r = httptest.NewRequestWithContext(ctx, "GET", "/v1/vaults/"+id, nil)
				requestHeaders(r, token, "")
			} else {
				r = httptest.NewRequestWithContext(ctx, "PUT", "/v1/vaults/"+id, strings.NewReader("racer"))
				requestHeaders(r, token, base)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			codes <- w.Code
		}(i)
	}
	refused := 0
	for refused < 23 {
		if code := <-codes; code != 429 {
			t.Fatalf("unadmitted request: %d", code)
		}
		refused++
	}
	eventually(t, s, func() bool { return s.vaultLocks[id] != nil && s.vaultLocks[id].refs == 2 })
	if n := waiters(); n != 1 {
		t.Fatalf("%d requests wait for the vault, want 1", n)
	}
	// Cancelling the waiter removes it from the queue and frees its slot
	// while the commit is still stalled.
	cancel()
	if code := <-codes; code != 503 {
		t.Fatalf("cancelled waiter: %d", code)
	}
	if n := waiters(); n != 0 {
		t.Fatalf("cancelled waiter still queued: %d", n)
	}
	eventually(t, s, func() bool { return s.devices[deviceID(token)].transfers == 1 })
	// A wait also ends on its own after requestTimeout.
	previous := requestTimeout
	requestTimeout = 50 * time.Millisecond
	w = chainGet(s, token, id, "")
	requestTimeout = previous
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("timed-out waiter: %d", w.Code)
	}
	close(release)
	if w := <-committed; w.Code != 200 {
		t.Fatalf("slow commit: %d", w.Code)
	}
	eventually(t, s, func() bool { return len(s.vaultLocks) == 0 && len(s.devices) == 0 && len(s.slots) == 0 })
	checkStorage(t, s)
}
