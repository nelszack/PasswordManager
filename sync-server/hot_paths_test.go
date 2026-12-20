package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInterleavedDeviceTransfersNeverExposePooledCiphertext(t *testing.T) {
	s, _, firstToken := fixture(t)
	secondToken := randomID() + randomID()
	digest := sha256.Sum256([]byte(secondToken))
	if err := os.WriteFile(filepath.Join(s.root, "devices", hex.EncodeToString(digest[:])+".json"), []byte("synthetic device"), 0600); err != nil {
		t.Fatal(err)
	}
	firstID, secondID := strings.Repeat("a", 32), strings.Repeat("b", 32)
	firstBody := bytes.Repeat([]byte("first-device-ciphertext"), 4097)
	secondBody := []byte("B") // A short read must never expose the other buffer's tail.
	put := func(token, id, base string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", "/v1/vaults/"+id, body)
		if gate, ok := body.(*gatedReader); ok {
			r.ContentLength = int64(gate.Reader.(*bytes.Reader).Len())
		}
		requestHeaders(r, token, base)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	firstBase, secondBase := "*", "*"
	for turn := 0; turn < 4; turn++ {
		// The first transfer owns a pool buffer while blocked on its body;
		// the other completes, then a subsequent short transfer reuses buffers.
		gate := &gatedReader{Reader: bytes.NewReader(firstBody), entered: make(chan struct{}), release: make(chan struct{})}
		result := make(chan *httptest.ResponseRecorder, 1)
		go func(base string) { result <- put(firstToken, firstID, base, gate) }(firstBase)
		await(t, gate.entered)
		second := put(secondToken, secondID, secondBase, bytes.NewReader(secondBody))
		close(gate.release)
		first := <-result
		if first.Code != 200 || second.Code != 200 {
			t.Fatalf("interleaved uploads: %d, %d", first.Code, second.Code)
		}
		firstBase, secondBase = etag(first), etag(second)
		for _, request := range []struct {
			token, id string
			body      []byte
		}{{firstToken, firstID, firstBody}, {secondToken, secondID, secondBody}} {
			response := chainGet(s, request.token, request.id, "")
			// PMC1 plus kind, version and exact ciphertext length.
			const prefix = 4 + 1 + 16 + 8
			body := response.Body.Bytes()
			if response.Code != 200 || len(body) < prefix || !bytes.Equal(body[prefix:], request.body) {
				t.Fatalf("device ciphertext mixed or length changed: %d, %d bytes", response.Code, len(body))
			}
		}
	}
	// Even bytes outside a subsequent short read have been cleared before Put.
	buffer := ciphertextBuffers.Get().(*[32 << 10]byte)
	defer ciphertextBuffers.Put(buffer)
	if !bytes.Equal(buffer[:], make([]byte, len(buffer))) {
		t.Fatal("ciphertext remained in a returned buffer")
	}
}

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
		if got := s.authorized(r) != ""; got != (content != "") {
			t.Fatalf("authorization for %d-byte registration = %v", len(content), got)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if s.authorized(r) != "" {
		t.Fatal("revoked device authorized")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if s.authorized(r) != "" {
		t.Fatal("directory authorized as a device")
	}
}
