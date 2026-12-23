package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A full download is a fence for its device's earlier uploads
// (docs/sync-deltas.md, Lost replies): once it answered, none of them
// commits.

func fenceCases(t *testing.T, run func(t *testing.T, s *server, token, id, base string)) {
	for _, existing := range []bool{false, true} {
		name := "creation"
		if existing {
			name = "update"
		}
		t.Run(name, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("e", 32)
			base := "*"
			if existing {
				base = etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
			}
			run(t, s, token, id, base)
		})
	}
}

// A commit stalled in its fsync (past its client's timeout) holds the vault
// lock: a full download waits for it and serves its result, also when the
// vault did not exist before it.
func TestAFullDownloadWaitsForACommitInProgress(t *testing.T) {
	fenceCases(t, func(t *testing.T, s *server, token, id, base string) {
		reached, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		s.commitHook = func(point string, _ *http.Request) {
			if point == "publishing" {
				once.Do(func() { close(reached); <-release })
			}
		}
		committed := make(chan *httptest.ResponseRecorder, 1)
		go func() { committed <- localPut(s, token, id, base, "stalled in its fsync") }()
		await(t, reached)
		downloaded := make(chan *httptest.ResponseRecorder, 1)
		go func() { downloaded <- chainGet(s, token, id, "") }()
		select {
		case w := <-downloaded:
			t.Fatalf("a download during a commit answered %d", w.Code)
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		c := <-committed
		if c.Code != 200 {
			t.Fatalf("commit: %d %s", c.Code, c.Body)
		}
		if w := <-downloaded; w.Code != 200 || etag(w) != etag(c) {
			t.Fatalf("download after the commit: %d %s, want %s", w.Code, etag(w), etag(c))
		}
	})
}

// An upload that arrived before the device's full download, but had not
// taken the vault lock yet, never commits after that download answered.
func TestAnUploadThatArrivedBeforeAFullDownloadNeverCommitsAfterIt(t *testing.T) {
	fenceCases(t, func(t *testing.T, s *server, token, id, base string) {
		hold, err := s.lockVault(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		waiting := func(n int) func() bool {
			return func() bool { return s.vaultLocks[id] != nil && s.vaultLocks[id].refs == n }
		}
		uploaded := make(chan *httptest.ResponseRecorder, 1)
		go func() { uploaded <- localPut(s, token, id, base, "abandoned") }()
		eventually(t, s, waiting(2))
		downloaded := make(chan *httptest.ResponseRecorder, 1)
		go func() { downloaded <- chainGet(s, token, id, "") }()
		eventually(t, s, waiting(3))
		hold()
		if w := <-uploaded; w.Code != 503 {
			t.Fatalf("fenced upload: %d %s", w.Code, w.Body)
		}
		w := <-downloaded
		if base == "*" && w.Code != 404 || base != "*" && (w.Code != 200 || etag(w) != base) {
			t.Fatalf("download: %d %s", w.Code, etag(w))
		}
		if state := s.state(id); base == "*" && state != nil || base != "*" && `"`+state.head().Version+`"` != base {
			t.Fatal("the fenced upload committed")
		}
		// Uploads the device makes afterwards commit as usual.
		if w := localPut(s, token, id, base, "after the download"); w.Code != 200 {
			t.Fatalf("later upload: %d %s", w.Code, w.Body)
		}
	})
}

// An upload whose client went away before it took the vault lock never
// commits.
func TestAnUploadItsClientAbandonedNeverCommits(t *testing.T) {
	fenceCases(t, func(t *testing.T, s *server, token, id, base string) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.commitHook = func(point string, _ *http.Request) {
			if point == "locked" {
				cancel()
			}
		}
		r := httptest.NewRequestWithContext(ctx, "PUT", "/v1/vaults/"+id, strings.NewReader("abandoned"))
		requestHeaders(r, token, base)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 503 {
			t.Fatalf("abandoned upload: %d %s", w.Code, w.Body)
		}
		if state := s.state(id); base == "*" && state != nil || base != "*" && `"`+state.head().Version+`"` != base {
			t.Fatal("the abandoned upload committed")
		}
	})
}

// Fence state is kept only while the device has uploads to that vault in
// flight: full downloads of any number of vault IDs (existing or not) add
// nothing, and finished uploads leave nothing behind.
func TestFenceStateLivesOnlyWhileUploadsAreInFlight(t *testing.T) {
	s, _, token := fixture(t)
	for i := 0; i < 1000; i++ {
		if w := chainGet(s, token, fmt.Sprintf("%032x", i), ""); w.Code != 404 {
			t.Fatalf("download of a missing vault: %d", w.Code)
		}
	}
	id := strings.Repeat("e", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
	chainGet(s, token, id, "")
	base = etag(localPut(s, token, id, base, "next"))
	fences := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.fences)
	}
	if n := fences(); n != 0 {
		t.Fatalf("%d fence entries without uploads in flight", n)
	}
	// An upload in flight has one, which its device's full download sets.
	hold, err := s.lockVault(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	uploaded := make(chan *httptest.ResponseRecorder, 1)
	go func() { uploaded <- localPut(s, token, id, base, "in flight") }()
	eventually(t, s, func() bool { return s.vaultLocks[id].refs == 2 })
	if n := fences(); n != 1 {
		t.Fatalf("%d fence entries with one upload in flight", n)
	}
	hold()
	<-uploaded
	if n := fences(); n != 0 {
		t.Fatalf("%d fence entries after the upload", n)
	}
}
