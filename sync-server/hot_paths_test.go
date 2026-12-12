package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIDValidationMatchesCanonicalHex(t *testing.T) {
	for _, value := range []string{"", "00", "ab", "aB", "AB", "ff", "f", "gg", "\x00\x00", "é", strings.Repeat("ab", 16), strings.Repeat("12", 32)} {
		for _, size := range []int{-1, 0, 1, 16, 32} {
			decoded, err := hex.DecodeString(value)
			want := err == nil && len(decoded) == size && value == strings.ToLower(value)
			if got := validID(value, size); got != want {
				t.Fatalf("validID(%q, %d) = %v, want %v", value, size, got, want)
			}
		}
	}
}

func TestAuthorizationRequiresReadableNonemptyRegistrationOnEveryRequest(t *testing.T) {
	s, _, token := fixture(t)
	r := httptest.NewRequest("GET", "/v1/vaults", nil)
	requestHeaders(r, token, "")
	digest := sha256.Sum256([]byte(token))
	path := filepath.Join(s.root, "devices", hex.EncodeToString(digest[:])+".json")
	for _, content := range []string{"", "x", "{}", strings.Repeat("x", 4096), ""} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if got := s.authorized(r); got != (content != "") {
			t.Fatalf("authorization for %d-byte registration = %v", len(content), got)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if s.authorized(r) {
		t.Fatal("revoked device authorized")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if s.authorized(r) {
		t.Fatal("directory authorized as a device")
	}
}
