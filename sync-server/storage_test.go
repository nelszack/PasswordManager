package main

import (
	"context"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// simulateDisk makes the data filesystem hold capacity bytes, of which the
// files under the storage root are used.
func simulateDisk(t *testing.T, s *server, capacity int64) {
	t.Helper()
	free := diskFree
	diskFree = func(string) (int64, error) {
		var used int64
		err := filepath.WalkDir(s.root, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				info, statErr := d.Info()
				if statErr == nil {
					used += info.Size()
				}
			}
			return nil
		})
		return capacity - used, err
	}
	t.Cleanup(func() { diskFree = free })
}

func vaultFiles(t *testing.T, s *server, id, pattern string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(s.root, "vaults", id, pattern))
	if err != nil {
		t.Fatal(err)
	}
	for i, file := range files {
		files[i] = filepath.Base(file)
	}
	return files
}

// When the disk is low, retained snapshots go first, oldest first across
// every vault, together with their deltas; current chains never go.
func TestFreeDiskFloorPrunesOldestHistoryFirstButNeverCurrent(t *testing.T) {
	s, _, token := fixture(t)
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	body := strings.Repeat("x", 1000)
	n := 0
	put := func(id, base string) string {
		t.Helper()
		time.Sleep(10 * time.Millisecond) // Distinct modification times order history.
		n++                               // Versions are content digests: every snapshot differs.
		w := localPut(s, token, id, base, fmt.Sprintf("%04d", n)+body[4:])
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return etag(w)
	}
	// Commit order: a1, a delta on a1, a2, a3, b1, b2, b3.
	a1 := put(a, "*")
	delta := etag(deltaPut(s, token, a, a1, "delta"))
	a2 := put(a, delta)
	a3 := put(a, a2)
	b1 := put(b, "*")
	b3 := put(b, put(b, b1))
	// Freeing a1 and its delta (1139 bytes) is enough for the next upload
	// of b.
	simulateDisk(t, s, 1<<20)
	free, err := diskFree(s.root)
	if err != nil {
		t.Fatal(err)
	}
	s.limits.minFree = free - int64(len(body)+maxHeadBytes) + 500
	b4 := etag(localPut(s, token, b, b3, body))
	if b4 == "" {
		t.Fatal("reclaimable history blocked an upload")
	}
	want := map[string][]string{a: {a2, a3}, b: {b4}} // b1 goes by --keep 3.
	for id, versions := range want {
		for _, version := range versions {
			if _, err := os.Stat(filepath.Join(s.root, "vaults", id, unquote(version)+".vault")); err != nil {
				t.Fatalf("kept the wrong snapshots: %v", err)
			}
		}
	}
	if got := vaultFiles(t, s, a, "*"); len(got) != 3 { // a2, a3 and head
		t.Fatalf("vault a holds %v after reclaiming a1 and its delta", got)
	}
	checkStorage(t, s)
	// Once only current chains remain, uploads are refused and the current
	// copies stay intact.
	simulateDisk(t, s, 0)
	if w := localPut(s, token, a, a3, body); w.Code != 507 {
		t.Fatalf("upload past the floor: %d", w.Code)
	}
	for id, head := range map[string]string{a: a3, b: b4} {
		if got := vaultFiles(t, s, id, "*.vault"); len(got) != 1 || got[0] != unquote(head)+".vault" {
			t.Fatalf("%s kept %v, want only its current snapshot", id, got)
		}
		if parts := parseChain(t, chainGet(s, token, id, "")); len(parts) != 1 || parts[0].body[4:] != body[4:] {
			t.Fatalf("current copy damaged: %+v", parts)
		}
	}
	checkStorage(t, s)
}

// Free space is held for an upload while its body streams, so concurrent
// uploads cannot both claim the same room, and is released afterwards.
func TestAdmittedUploadsHoldFreeSpaceUntilTheyFinish(t *testing.T) {
	s, _, token := fixture(t)
	simulateDisk(t, s, 1<<20)
	free, err := diskFree(s.root)
	if err != nil {
		t.Fatal(err)
	}
	s.limits.minFree = free - 1500 // Room for 1500 more bytes.
	body := &gatedReader{Reader: strings.NewReader("small"), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(body.release)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("a", 32), body)
	r.ContentLength = int64(len("small"))
	requestHeaders(r, token, "*")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	await(t, body.entered)
	// 1050 bytes and a head file fit in the 1500 above the floor on their
	// own, but not beside the 5+maxHeadBytes held for the first upload.
	other := strings.Repeat("b", 32)
	if denied := localPut(s, token, other, "*", strings.Repeat("x", 1050)); denied.Code != 507 {
		t.Fatalf("free space admitted twice: %d", denied.Code)
	}
	body.release <- struct{}{}
	await(t, done)
	if w.Code != 200 {
		t.Fatalf("upload: %d", w.Code)
	}
	// The first upload's record and head now use 157 bytes, and nothing is held.
	if w := localPut(s, token, other, "*", strings.Repeat("x", 1050)); w.Code != 200 {
		t.Fatalf("released space refused: %d", w.Code)
	}
	checkStorage(t, s)
}

// The vault limit counts vaults whose first commit is in progress, so two
// new vaults cannot both take the last place.
func TestVaultLimitCountsFirstCommits(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.maxVaults = 2
	existing := strings.Repeat("1", 32)
	base := etag(localPut(s, token, existing, "*", "first"))
	// Both new uploads pass the early check while the first body streams.
	body := &gatedReader{Reader: strings.NewReader("slow"), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(body.release)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+strings.Repeat("2", 32), body)
	r.ContentLength = 4
	requestHeaders(r, token, "*")
	slow := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(slow, r); close(done) }()
	await(t, body.entered)
	if w := localPut(s, token, strings.Repeat("3", 32), "*", "fast"); w.Code != 200 {
		t.Fatalf("second vault: %d", w.Code)
	}
	body.release <- struct{}{}
	await(t, done)
	if slow.Code != 507 {
		t.Fatalf("vault past the limit: %d", slow.Code)
	}
	if w := localPut(s, token, strings.Repeat("4", 32), "*", "late"); w.Code != 507 {
		t.Fatalf("vault past the limit: %d", w.Code)
	}
	// Existing vaults keep working at the limit.
	if w := localPut(s, token, existing, base, "second"); w.Code != 200 {
		t.Fatalf("existing vault at the limit: %d", w.Code)
	}
	checkStorage(t, s)
}

// History that a busy vault holds is not proof of a full disk: the upload
// is told to retry (503), and fits once that vault is free.
func TestReclaimBehindABusyVaultAsksToRetry(t *testing.T) {
	s, _, token := fixture(t)
	busy, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	body := strings.Repeat("x", 1000)
	head := etag(localPut(s, token, busy, "*", body))
	time.Sleep(10 * time.Millisecond)
	head = etag(localPut(s, token, busy, head, body+"2")) // Leaves one reclaimable snapshot.
	simulateDisk(t, s, 1<<20)
	free, err := diskFree(s.root)
	if err != nil {
		t.Fatal(err)
	}
	s.limits.minFree = free - int64(len(body)+maxHeadBytes) + 500
	unlock, err := s.lockVault(context.Background(), busy)
	if err != nil {
		t.Fatal(err)
	}
	previous := requestTimeout
	requestTimeout = 50 * time.Millisecond
	w := localPut(s, token, other, "*", body)
	requestTimeout = previous
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("upload behind a busy vault: %d %s", w.Code, w.Body)
	}
	unlock()
	if w := localPut(s, token, other, "*", body); w.Code != 200 {
		t.Fatalf("upload after the vault was released: %d", w.Code)
	}
	if got := vaultFiles(t, s, busy, "*.vault"); len(got) != 1 || got[0] != unquote(head)+".vault" {
		t.Fatalf("busy vault kept %v", got)
	}
	checkStorage(t, s)
}
