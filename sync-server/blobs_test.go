package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func blobID(n byte) string { return strings.Repeat(hex.EncodeToString([]byte{n}), 32) }

func sealedBlob(content string) string {
	return string(blobMagic) + strings.Repeat("n", 24) + content + strings.Repeat("t", 16)
}

func blobPut(s *server, token, id, blob, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id+"/blobs/"+blob, strings.NewReader(body))
	requestHeaders(r, token, "")
	if key != testWriteKey {
		r.Header.Set(writeKeyHeader, key)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func blobGet(s *server, token, id, blob string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/vaults/"+id+"/blobs/"+blob, nil)
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// A delta names the blobs it references; the server refuses it until each
// is stored, so a committed record never names a blob the server lacks.
func TestDeltasRequireTheirBlobsAndBlobsAreServedPerVault(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("a", 32)
	if w := blobPut(s, token, id, blobID(1), sealedBlob("early"), testWriteKey); w.Code != 404 {
		t.Fatalf("blob for a vault that does not exist: %d", w.Code)
	}
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	w := deltaPut(s, token, id, base, "with blobs", blobID(1), blobID(2))
	var reply struct{ Missing []string }
	if w.Code != 424 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || !reflect.DeepEqual(reply.Missing, []string{blobID(1), blobID(2)}) {
		t.Fatalf("delta with missing blobs: %d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		blob, body, key string
		code            int
	}{
		{blobID(1), sealedBlob("one"), strings.Repeat("0", 64), 403},
		{blobID(1), sealedBlob("one"), "", 403},
		{blobID(1), "not a sealed blob at all, but long enough to pass the size check", testWriteKey, 400},
		{strings.ToUpper(blobID(10)), sealedBlob("one"), testWriteKey, 404},
		{blobID(1), sealedBlob(strings.Repeat("x", maxBlob)), testWriteKey, 413},
		{blobID(1), sealedBlob("one"), testWriteKey, 204},
		{blobID(2), sealedBlob("two"), testWriteKey, 204},
		{blobID(2), sealedBlob("two"), testWriteKey, 204}, // Idempotent.
	} {
		if w := blobPut(s, token, id, c.blob, c.body, c.key); w.Code != c.code {
			t.Fatalf("blob %s: %d %s, want %d", c.blob, w.Code, w.Body, c.code)
		}
	}
	if w := deltaPut(s, token, id, base, "with blobs", blobID(1), blobID(2)); w.Code != 200 {
		t.Fatalf("delta after its blobs: %d %s", w.Code, w.Body)
	}
	if w := blobGet(s, token, id, blobID(1)); w.Code != 200 || w.Body.String() != sealedBlob("one") {
		t.Fatalf("blob download: %d %q", w.Code, w.Body)
	}
	other := strings.Repeat("b", 32)
	localPut(s, token, other, "*", strings.Repeat("o", 2000))
	if w := blobGet(s, token, other, blobID(1)); w.Code != 404 {
		t.Fatalf("blob served for another vault: %d", w.Code)
	}
	if w := blobGet(s, "", id, blobID(1)); w.Code != 401 {
		t.Fatalf("blob without a device token: %d", w.Code)
	}
	checkStorage(t, s)
}

// Blobs stay while a retained delta declares them, or for blobGrace after
// their upload. A snapshot supersedes the deltas, so their blobs go once
// their grace ends.
func TestBlobCollectionKeepsReferencedAndRecentBlobs(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.keep = 2
	id := strings.Repeat("c", 32)
	dir := filepath.Join(s.root, "vaults", id)
	head := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	for _, n := range []byte{1, 2, 3} {
		if w := blobPut(s, token, id, blobID(n), sealedBlob(string('0'+n)), testWriteKey); w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
	head = etag(deltaPut(s, token, id, head, "first", blobID(1)))
	// Blob 3 is old and unreferenced, blob 2 too but recent.
	old := time.Now().Add(-2 * blobGrace)
	for _, n := range []byte{1, 3} {
		os.Chtimes(filepath.Join(dir, "blobs", blobID(n)), old, old)
	}
	collectBlobs(dir, time.Now(), s.state(id))
	if got := storedBlobs(dir); !reflect.DeepEqual(got, []string{blobID(1), blobID(2)}) {
		t.Fatalf("while the delta is current: %v", got)
	}
	// A snapshot supersedes the delta that declared blob 1, so it goes.
	localPut(s, token, id, head, strings.Repeat("t", 2000))
	if got := storedBlobs(dir); !reflect.DeepEqual(got, []string{blobID(2)}) {
		t.Fatalf("after the snapshot: %v", got)
	}
	// Startup collects the same way, and removes interrupted uploads.
	collectBlobs(dir, time.Now().Add(2*blobGrace), s.state(id))
	if got := storedBlobs(dir); len(got) != 0 {
		t.Fatalf("after the grace period: %v", got)
	}
	checkStorage(t, s)
}

// The write key: a device token alone reads but cannot write; the key is
// set by the first upload, stored only as a hash, and replaced only by a
// full snapshot that presents the old one, in the same head rename.
func TestWritesNeedTheVaultWriteKey(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	put := func(path, base, body string, headers map[string]string) int {
		r := httptest.NewRequest("PUT", "/v1/vaults/"+id+path, strings.NewReader(body))
		requestHeaders(r, token, base)
		for name, value := range headers {
			if value == "" {
				r.Header.Del(name)
			} else {
				r.Header.Set(name, value)
			}
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if code := put("", "*", "first", map[string]string{writeKeyHeader: ""}); code != 403 {
		t.Fatalf("creation without a write key: %d", code)
	}
	if code := put("", "*", "first", map[string]string{writeKeyHeader: "short"}); code != 403 {
		t.Fatalf("creation with an invalid write key: %d", code)
	}
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	dir := filepath.Join(s.root, "vaults", id)
	stored, _ := os.ReadFile(filepath.Join(dir, "head"))
	if bytes.Contains(stored, []byte(testWriteKey)) {
		t.Fatal("the head file holds the write key itself")
	}
	wrong := strings.Repeat("8", 64)
	delta := string(deltaRecord(id, 1, base, base, nil, "x"))
	for name, code := range map[string]int{
		"snapshot without key":  put("", base, "next", map[string]string{writeKeyHeader: ""}),
		"snapshot, wrong key":   put("", base, "next", map[string]string{writeKeyHeader: wrong}),
		"delta, wrong key":      put("/delta", base, delta, map[string]string{writeKeyHeader: wrong}),
		"rotation, wrong key":   put("", base, "next", map[string]string{writeKeyHeader: wrong, newWriteKeyHeader: wrong}),
		"stale base, wrong key": put("", `"`+strings.Repeat("0", 64)+`"`, "next", map[string]string{writeKeyHeader: wrong}),
		"new key on a delta":    put("/delta", base, delta, map[string]string{newWriteKeyHeader: wrong}),
		"invalid new key":       put("", base, "next", map[string]string{newWriteKeyHeader: "short"}),
	} {
		want := 403
		switch name {
		case "stale base, wrong key":
			want = 412 // Compare-and-swap is checked first.
		case "new key on a delta", "invalid new key":
			want = 400
		}
		if code != want {
			t.Errorf("%s: %d, want %d", name, code, want)
		}
	}
	if w := chainGet(s, token, id, ""); w.Code != 200 || etag(w) != base {
		t.Fatalf("refused writes changed the vault: %d", w.Code)
	}
	// A rotation commits the new key with its snapshot; a failed head
	// rename keeps the old one.
	restore := injectCommitFault(t, "head-rename")
	if code := put("", base, "rotated", map[string]string{newWriteKeyHeader: wrong}); code != 500 {
		t.Fatalf("faulted rotation: %d", code)
	}
	restore()
	if code := put("", base, "rotated", map[string]string{newWriteKeyHeader: wrong}); code != 200 {
		t.Fatalf("rotation: %d", code)
	}
	rotated := etag(chainGet(s, token, id, ""))
	if code := put("", rotated, "after", nil); code != 403 {
		t.Fatalf("old key after rotation: %d", code)
	}
	if code := put("", rotated, "after", map[string]string{writeKeyHeader: wrong}); code != 200 {
		t.Fatalf("new key after rotation: %d", code)
	}
	if restarted := restart(t, s); restarted.state(id).writeKey != s.state(id).writeKey {
		t.Fatal("restart lost the write key")
	}
	checkStorage(t, s)
}

// A blob over the vault's attachment storage is refused with a distinct
// 409, after collecting what can go; the client then uploads a full
// snapshot, which supersedes the deltas that kept the stored blobs, and
// collection frees them.
func TestAFullBlobStoreAsksForASnapshotThatLetsCollectionFreeIt(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	dir := filepath.Join(s.root, "vaults", id)
	head := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	if err := os.Mkdir(filepath.Join(dir, "blobs"), 0700); err != nil {
		t.Fatal(err)
	}
	// Stored blobs past the bound, all older than the grace period and all
	// declared by a delta of the current chain.
	old := time.Now().Add(-2 * blobGrace)
	var declared []string
	for n := byte(1); int64(len(declared))*(maxBlob-48) <= maxVaultBlobs; n++ {
		path := filepath.Join(dir, "blobs", blobID(n))
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, maxBlob-48); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(path, old, old)
		declared = append(declared, blobID(n))
	}
	head = etag(deltaPut(s, token, id, head, "attachments", declared...))
	w := blobPut(s, token, id, blobID(200), sealedBlob("one more"), testWriteKey)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "full snapshot") {
		t.Fatalf("blob over the bound: %d %s", w.Code, w.Body)
	}
	if got := storedBlobs(dir); len(got) != len(declared) {
		t.Fatalf("a refused blob changed the store: %d blobs", len(got))
	}
	if w := localPut(s, token, id, head, strings.Repeat("t", 2000)); w.Code != 200 {
		t.Fatalf("snapshot: %d", w.Code)
	}
	if got := storedBlobs(dir); len(got) != 0 {
		t.Fatalf("after the snapshot: %d blobs", len(got))
	}
	if w := blobPut(s, token, id, blobID(200), sealedBlob("one more"), testWriteKey); w.Code != 204 {
		t.Fatalf("blob after the snapshot: %d %s", w.Code, w.Body)
	}
	checkStorage(t, s)
}
