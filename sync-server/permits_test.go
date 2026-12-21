package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// keyID is the PM-Write-Key-Id of write key key (hex).
func keyID(key string) string {
	raw, _ := hex.DecodeString(key)
	return writeKeyID(sha256.Sum256(raw))
}

func TestCreatingAVaultNeedsAnUnexpiredPermitForThatDeviceAndVault(t *testing.T) {
	s, _, owner := fixture(t)
	s.openCreation = false
	other := addDevice(t, s)
	id, elsewhere := strings.Repeat("c", 32), strings.Repeat("d", 32)
	refusedCreate := func(w *httptest.ResponseRecorder) bool {
		return w.Code == 403 && strings.Contains(w.Body.String(), "creation permit")
	}
	// Without a permit no device, enrolled or not, claims a vault ID.
	if w := localPut(s, other, id, "*", "hijack"); !refusedCreate(w) {
		t.Fatalf("created without a permit: %d %s", w.Code, w.Body)
	}
	if err := grantPermit(s.root, deviceID(owner), id, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A permit is the named device's, for the named vault only.
	if w := localPut(s, other, id, "*", "hijack"); !refusedCreate(w) {
		t.Fatalf("another device used the owner's permit: %d", w.Code)
	}
	if w := localPut(s, owner, elsewhere, "*", "elsewhere"); !refusedCreate(w) {
		t.Fatalf("permit for one vault created another: %d", w.Code)
	}
	first := localPut(s, owner, id, "*", "owner")
	if first.Code != 200 {
		t.Fatalf("permitted creation: %d %s", first.Code, first.Body)
	}
	// Creating used the permit up; writes to the existing vault need none.
	if _, err := os.Stat(permitPath(s.root, deviceID(owner))); !os.IsNotExist(err) {
		t.Fatalf("permit not consumed: %v", err)
	}
	if w := localPut(s, owner, id, etag(first), "next"); w.Code != 200 {
		t.Fatalf("write to an existing vault: %d", w.Code)
	}
	if w := localPut(s, owner, elsewhere, "*", "second"); !refusedCreate(w) {
		t.Fatalf("one permit created two vaults: %d", w.Code)
	}
	// An expired permit, or one for an unknown or invalid device, never works.
	if err := grantPermit(s.root, deviceID(owner), "", time.Minute, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := localPut(s, owner, elsewhere, "*", "late"); !refusedCreate(w) {
		t.Fatalf("expired permit: %d", w.Code)
	}
	if err := grantPermit(s.root, strings.Repeat("e", 64), "", time.Hour, time.Now()); err == nil {
		t.Fatal("permit for an unregistered device")
	}
	if err := grantPermit(s.root, "../devices/x", "", time.Hour, time.Now()); err == nil {
		t.Fatal("permit for an invalid device ID")
	}
	// An unrestricted permit creates any one vault, and survives a restart.
	if err := grantPermit(s.root, deviceID(other), "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	restarted := restart(t, s)
	restarted.openCreation = false
	if w := localPut(restarted, other, elsewhere, "*", "other"); w.Code != 200 {
		t.Fatalf("unrestricted permit: %d %s", w.Code, w.Body)
	}
	// Blobs are never stored for a vault that does not exist.
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("f", 32)+"/blobs/"+strings.Repeat("1", 64), strings.NewReader("x"))
	requestHeaders(r, other, "")
	w := httptest.NewRecorder()
	restarted.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("blob for a missing vault: %d", w.Code)
	}
	checkStorage(t, restarted)
}

func TestRepliesNameTheInstalledWriteKey(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("c", 32)
	first := localPut(s, token, id, "*", "one")
	if first.Code != 200 || first.Header().Get(writeKeyIDHeader) != keyID(testWriteKey) {
		t.Fatalf("upload reply: %d %q", first.Code, first.Header().Get(writeKeyIDHeader))
	}
	rotated := strings.Repeat("8", 64)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id, strings.NewReader("two"))
	requestHeaders(r, token, etag(first))
	r.Header.Set(newWriteKeyHeader, rotated)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get(writeKeyIDHeader) != keyID(rotated) {
		t.Fatalf("rotation reply: %d %q", w.Code, w.Header().Get(writeKeyIDHeader))
	}
	// A refused key learns which key is installed, so a client holding it
	// in its history retries with it.
	refused := localPut(s, token, id, etag(w), "three")
	if refused.Code != 403 || refused.Header().Get(writeKeyIDHeader) != keyID(rotated) {
		t.Fatalf("refusal: %d %q", refused.Code, refused.Header().Get(writeKeyIDHeader))
	}
	for _, method := range []string{"HEAD", "GET"} {
		r := httptest.NewRequest(method, "/v1/vaults/"+id, nil)
		requestHeaders(r, token, "")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get(writeKeyIDHeader) != keyID(rotated) {
			t.Fatalf("%s: %d %q", method, w.Code, w.Header().Get(writeKeyIDHeader))
		}
	}
	if w := chainGet(s, token, id, unquote(etag(w))); w.Code != 304 || w.Header().Get(writeKeyIDHeader) != keyID(rotated) {
		t.Fatalf("not modified: %d %q", w.Code, w.Header().Get(writeKeyIDHeader))
	}
}

// One unrestricted permit never creates two vaults, even when both
// creations run at once: it is claimed under permitsMu, durably, before
// either commit publishes, and a claimed permit allows nothing else.
func TestOnePermitNeverCreatesTwoVaultsAtOnce(t *testing.T) {
	s, _, owner := fixture(t)
	s.openCreation = false
	device := deviceID(owner)
	for round := 0; round < 20; round++ {
		if err := grantPermit(s.root, device, "", time.Hour, time.Now()); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		codes := make([]int, 2)
		var done sync.WaitGroup
		for i := range codes {
			done.Add(1)
			go func() {
				defer done.Done()
				<-start
				codes[i] = localPut(s, owner, fmt.Sprintf("%032x", 2*round+i), "*", "racing").Code
			}()
		}
		close(start)
		done.Wait()
		if !(codes[0] == 200 && codes[1] == 403 || codes[0] == 403 && codes[1] == 200) {
			t.Fatalf("round %d: %v", round, codes)
		}
		if _, err := os.Stat(permitPath(s.root, device)); !os.IsNotExist(err) {
			t.Fatalf("round %d: permit not consumed: %v", round, err)
		}
	}
	// A claim blocks other creations until it is released.
	if err := grantPermit(s.root, device, "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	first, second := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if err := s.claimPermit(device, first); err != nil {
		t.Fatal(err)
	}
	if s.mayCreate(device, second) || !errors.Is(s.claimPermit(device, second), errPermitClaimed) {
		t.Fatal("a claimed permit allowed a second creation")
	}
	s.releasePermit(device, first)
	if w := localPut(s, owner, second, "*", "after release"); w.Code != 200 {
		t.Fatalf("released permit: %d %s", w.Code, w.Body)
	}
}

// A stop during a creation leaves its permit claimed. On restart it is used
// up if the vault exists, and released if the vault was never committed.
func TestAnInterruptedCreationSettlesItsPermitOnRestart(t *testing.T) {
	s, _, owner := fixture(t)
	s.openCreation = false
	device := deviceID(owner)
	created, uncommitted := strings.Repeat("c", 32), strings.Repeat("d", 32)
	// Stopped after the vault's head was published, before the permit was
	// removed.
	if err := grantPermit(s.root, device, "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.claimPermit(device, created); err != nil {
		t.Fatal(err)
	}
	s.openCreation = true
	if w := localPut(s, owner, created, "*", "made"); w.Code != 200 {
		t.Fatalf("create: %d", w.Code)
	}
	restarted := restart(t, s)
	restarted.openCreation = false
	if _, err := os.Stat(permitPath(s.root, device)); !os.IsNotExist(err) {
		t.Fatalf("used permit kept: %v", err)
	}
	if w := localPut(restarted, owner, uncommitted, "*", "second"); w.Code != 403 {
		t.Fatalf("used permit created another vault: %d", w.Code)
	}
	// Stopped after the claim, before the vault's head was written.
	if err := grantPermit(s.root, device, "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := restarted.claimPermit(device, uncommitted); err != nil {
		t.Fatal(err)
	}
	if restarted.mayCreate(device, uncommitted) {
		t.Fatal("a claimed permit is usable before the restart settles it")
	}
	again := restart(t, restarted)
	again.openCreation = false
	if w := localPut(again, owner, uncommitted, "*", "retried"); w.Code != 200 {
		t.Fatalf("released permit: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(permitPath(s.root, device)); !os.IsNotExist(err) {
		t.Fatalf("permit not consumed: %v", err)
	}
}
