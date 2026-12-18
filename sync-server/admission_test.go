package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// One credential holds at most deviceWaits event long-polls.
func TestDeviceEventWaitLimit(t *testing.T) {
	s, h, token := fixture(t)
	other := addDevice(t, s)
	s.mu.Lock()
	generation := s.generation
	s.mu.Unlock()
	poll := func(token string) *http.Response {
		req, _ := http.NewRequest("GET", h.URL+"/v1/events?since="+generation, nil)
		requestHeaders(req, token, "")
		res, err := h.Client().Do(req)
		if err != nil {
			t.Error(err)
			return nil
		}
		res.Body.Close()
		return res
	}
	results := make(chan *http.Response, 3)
	for _, t := range []string{token, token, other} {
		go func() { results <- poll(t) }()
	}
	eventually(t, s, func() bool {
		return s.devices[deviceID(token)] != nil && s.devices[deviceID(token)].waits == 2 &&
			s.devices[deviceID(other)] != nil
	})
	if res := poll(token); res == nil || res.StatusCode != 429 {
		t.Fatalf("third wait of one device: %v", res)
	}
	// Without a matching cursor nothing waits, so nothing is limited.
	if res := request(t, h, token, "GET", "/v1/events", "", ""); res.StatusCode != 200 {
		t.Fatalf("event cursor request: %s", res.Status)
	}
	if res := request(t, h, token, "PUT", "/v1/vaults/"+strings.Repeat("6", 32), "*", "wake"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	for i := 0; i < 3; i++ {
		if res := <-results; res == nil || res.StatusCode != 200 {
			t.Fatalf("woken wait: %v", res)
		}
	}
	eventually(t, s, func() bool { return len(s.devices) == 0 })
}
