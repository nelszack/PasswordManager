package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// waitResult is how a waiting download ended.
type waitResult struct {
	status int
	body   string
	after  time.Duration
	err    error
}

// startWait sends a waiting download for path from version and reports its
// result on the returned channel.
func startWait(ctx context.Context, h *httptest.Server, token, path, version string, seconds string) <-chan waitResult {
	done := make(chan waitResult, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, "GET", h.URL+path, nil)
		requestHeaders(req, token, "")
		req.Header.Set("If-None-Match", version)
		req.Header.Set("Prefer", "wait="+seconds)
		started := time.Now()
		res, err := h.Client().Do(req)
		if err != nil {
			done <- waitResult{err: err, after: time.Since(started)}
			return
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		done <- waitResult{status: res.StatusCode, body: string(body), after: time.Since(started), err: err}
	}()
	return done
}

func result(t *testing.T, done <-chan waitResult, within time.Duration) waitResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(within):
		t.Fatalf("the wait did not end within %v", within)
		return waitResult{}
	}
}

// waitsOf reports how many waits device holds.
func waitsOf(s *server, device string) int {
	if use := s.devices[device]; use != nil {
		return len(use.waits)
	}
	return 0
}

// A wait longer than the ordinary request deadline extends its own
// connection deadlines: it is answered (not cut off when the ordinary
// read deadline would have cancelled it), and the reply gets an ordinary
// write deadline again.
func TestAWaitOutlivesTheOrdinaryRequestDeadline(t *testing.T) {
	skipDurability(t) // Commits must take far less than the 300 ms deadline.
	saved := requestTimeout
	requestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { requestTimeout = saved })
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("a", 32)
	version := request(t, h, token, "PUT", path, "*", "first").Header.Get("ETag")
	quiet := result(t, startWait(context.Background(), h, token, path, version, "1"), 5*time.Second)
	if quiet.err != nil || quiet.status != 304 || quiet.after < time.Second {
		t.Fatalf("quiet wait: %+v", quiet)
	}
	// A change after the ordinary deadline is still delivered.
	woken := startWait(context.Background(), h, token, path, version, "2")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(token)) == 1 })
	time.Sleep(3 * requestTimeout)
	if res := request(t, h, token, "PUT", path, version, "second"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	changed := result(t, woken, 5*time.Second)
	if changed.err != nil || changed.status != 200 || !strings.Contains(changed.body, "second") {
		t.Fatalf("woken wait: %+v", changed)
	}
}

// A device whose connections dropped without a close comes back with new
// waits while its old ones still count: at the limit, its newest wait for a
// vault replaces its oldest wait for that vault (answered 304 at once), so
// the device is not refused until the old waits expire.
func TestANewWaitReplacesTheDevicesOldestWaitForThatVault(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("b", 32)
	version := request(t, h, token, "PUT", path, "*", "first").Header.Get("ETag")
	oldest := startWait(context.Background(), h, token, path, version, "60")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(token)) == 1 })
	older := startWait(context.Background(), h, token, path, version, "60")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(token)) == 2 })
	newest := startWait(context.Background(), h, token, path, version, "60")
	if r := result(t, oldest, 5*time.Second); r.err != nil || r.status != 304 {
		t.Fatalf("replaced wait: %+v", r)
	}
	eventually(t, s, func() bool { return waitsOf(s, deviceID(token)) == 2 })
	if res := request(t, h, token, "PUT", path, version, "second"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	for _, done := range []<-chan waitResult{older, newest} {
		if r := result(t, done, 5*time.Second); r.err != nil || r.status != 200 {
			t.Fatalf("remaining wait: %+v", r)
		}
	}
	eventually(t, s, func() bool { return len(s.devices) == 0 })
}

// Revoking a device ends its waits within authRecheck, and a wait that was
// already woken by a commit made after the revocation never delivers it.
func TestARevokedDeviceWaitEndsAndReceivesNothing(t *testing.T) {
	saved := authRecheck
	t.Cleanup(func() { authRecheck = saved })
	s, h, token := fixture(t)
	writer := addDevice(t, s)
	revoke := func(token string) {
		if err := os.Remove(filepath.Join(s.root, "devices", deviceID(token)+".json")); err != nil {
			t.Fatal(err)
		}
	}
	path := "/v1/vaults/" + strings.Repeat("c", 32)
	version := request(t, h, writer, "PUT", path, "*", "first").Header.Get("ETag")

	authRecheck = 50 * time.Millisecond
	waiter := addDevice(t, s)
	idle := startWait(context.Background(), h, waiter, path, version, "60")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(waiter)) == 1 })
	revoke(waiter)
	if r := result(t, idle, 5*time.Second); r.err != nil || r.status != 401 {
		t.Fatalf("revoked idle wait: %+v", r)
	}

	// The commit wakes the wait before any recheck: it is still refused.
	authRecheck = time.Hour
	waiter = addDevice(t, s)
	woken := startWait(context.Background(), h, waiter, path, version, "60")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(waiter)) == 1 })
	revoke(waiter)
	if res := request(t, h, writer, "PUT", path, version, "after revocation"); res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	r := result(t, woken, 5*time.Second)
	if r.err != nil || r.status != 401 || strings.Contains(r.body, "after revocation") {
		t.Fatalf("revoked woken wait: %+v", r)
	}
	_ = token
}

// Shutting down ends every waiting download at once with 503 and a
// Retry-After, instead of holding the stop for the whole wait.
func TestShutdownEndsWaitsAtOnce(t *testing.T) {
	s, h, token := fixture(t)
	path := "/v1/vaults/" + strings.Repeat("d", 32)
	version := request(t, h, token, "PUT", path, "*", "first").Header.Get("ETag")
	done := startWait(context.Background(), h, token, path, version, "60")
	eventually(t, s, func() bool { return waitsOf(s, deviceID(token)) == 1 })
	s.shutdown()
	if r := result(t, done, 5*time.Second); r.err != nil || r.status != 503 {
		t.Fatalf("wait during shutdown: %+v", r)
	}
	// A wait that starts while stopping ends at once too.
	if r := result(t, startWait(context.Background(), h, token, path, version, "60"), 5*time.Second); r.status != 503 {
		t.Fatalf("wait after shutdown: %+v", r)
	}
}
