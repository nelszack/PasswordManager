package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"strings"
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
	s.mayCreate = s.permitted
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
	restarted.mayCreate = restarted.permitted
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
