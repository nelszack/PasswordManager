package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func localPut(s *server, token, id, base, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id, strings.NewReader(body))
	requestHeaders(r, token, base)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// checkStorage checks that no upload still holds free space and that the
// index matches the disk.
func checkStorage(t *testing.T, s *server) {
	t.Helper()
	s.mu.Lock()
	pending := s.pending
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("free space still held: %d", pending)
	}
	checkIndex(t, s)
}

// checkIndex compares the in-memory index with what a restart reads from disk.
func checkIndex(t *testing.T, s *server) {
	t.Helper()
	fromDisk, err := loadIndex(s.root)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Compare what a state commits, not how its records are shared (used).
	committed := func(index map[string]*vaultState) map[string]vaultState {
		states := map[string]vaultState{}
		for id, state := range index {
			if state != nil {
				states[id] = vaultState{records: state.records, writeKey: state.writeKey, err: state.err}
			}
		}
		return states
	}
	if err != nil || len(fromDisk) != len(s.vaults) || !reflect.DeepEqual(committed(fromDisk), committed(s.vaults)) {
		t.Fatalf("index differs from disk (%v):\nmemory %s\ndisk   %s", err, describeIndex(s.vaults), describeIndex(fromDisk))
	}
}

func describeIndex(index map[string]*vaultState) string {
	var b strings.Builder
	for id, state := range index {
		fmt.Fprintf(&b, "%s: %+v err=%v; ", id, state.records, state.err)
	}
	return b.String()
}

func TestRecordCommitBarriersAndWireRepresentation(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("1", 32)
	flushFile, flushDir := syncFile, syncDirectory
	var files int
	var dirs []string
	var mu sync.Mutex // The record and the head are flushed at the same time.
	syncFile = func(f *os.File) error { mu.Lock(); files++; mu.Unlock(); return flushFile(f) }
	syncDirectory = func(dir string) error { dirs = append(dirs, dir); return flushDir(dir) }
	t.Cleanup(func() { syncFile, syncDirectory = flushFile, flushDir })
	first := localPut(s, token, id, "*", "opaque")
	// The record and the head file, then the parent and the vault directory.
	if first.Code != 200 || files != 2 || len(dirs) != 2 {
		t.Fatalf("first commit: %d files %d dirs %v", first.Code, files, dirs)
	}
	files, dirs = 0, nil
	next := localPut(s, token, id, first.Header().Get("ETag"), "next-ciphertext")
	if next.Code != 200 || files != 2 || len(dirs) != 1 || dirs[0] != filepath.Join(s.root, "vaults", id) {
		t.Fatalf("repeat commit: %d files %d dirs %v", next.Code, files, dirs)
	}
	var wire map[string]any
	if err := json.Unmarshal(next.Body.Bytes(), &wire); err != nil || len(wire) != 2 || wire["size"] != float64(len("next-ciphertext")) ||
		wire["version"] != versionOf([]byte("next-ciphertext")) || next.Header().Get("ETag") != `"`+versionOf([]byte("next-ciphertext"))+`"` {
		t.Fatalf("HTTP shape: %s %v", next.Body, err)
	}
	checkStorage(t, s)
}

func TestCommitAcknowledgementWaitsForEachBarrier(t *testing.T) {
	for _, barrier := range []string{"record", "head", "directory"} {
		t.Run(barrier, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("2", 32)
			base := localPut(s, token, id, "*", "initial").Header().Get("ETag")
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			flushFile, flushDir := syncFile, syncDirectory
			if barrier != "directory" {
				syncFile = func(f *os.File) error {
					if stagedKind(f) == barrier {
						close(entered)
						<-release
					}
					return flushFile(f)
				}
			} else {
				syncDirectory = func(dir string) error { close(entered); <-release; return flushDir(dir) }
			}
			t.Cleanup(func() { syncFile, syncDirectory = flushFile, flushDir })
			done := make(chan struct{})
			go func() {
				defer close(done)
				if w := localPut(s, token, id, base, "replacement"); w.Code != 200 {
					t.Errorf("upload: %d", w.Code)
				}
			}()
			await(t, entered)
			select {
			case <-done:
				t.Fatal("acknowledged before durability barrier")
			default:
			}
			release <- struct{}{}
			await(t, done)
		})
	}
}

// stagedKind names a staged file: a commit's "record" or its new "head".
func stagedKind(f *os.File) string {
	if strings.HasPrefix(filepath.Base(f.Name()), ".pending-") {
		return "head"
	}
	return "record"
}

// Both snapshot and delta commits use the same barriers. Restore explicitly
// before restarting, and through Cleanup even when an assertion aborts the case.
func injectCommitFault(t *testing.T, phase string) func() {
	t.Helper()
	flush, rename, dirSync := syncFile, renameSnapshot, syncDirectory
	restore := func() { syncFile, renameSnapshot, syncDirectory = flush, rename, dirSync }
	t.Cleanup(restore)
	switch phase {
	case "sync-enospc", "sync-eio":
		syncFile = func(*os.File) error {
			if phase == "sync-enospc" {
				return syscall.ENOSPC
			}
			return syscall.EIO
		}
	case "record-sync", "head-sync":
		// Only one of the two concurrent flushes fails.
		syncFile = func(f *os.File) error {
			if stagedKind(f)+"-sync" == phase {
				return syscall.EIO
			}
			return flush(f)
		}
	case "directory-sync":
		syncDirectory = func(string) error { return syscall.EIO }
	case "snapshot-rename", "delta-rename", "head-rename":
		renameSnapshot = func(from, to string) error {
			if (phase == "head-rename") == (filepath.Base(to) == "head") {
				return syscall.ENOSPC
			}
			return rename(from, to)
		}
	default:
		t.Fatalf("unknown commit fault: %s", phase)
	}
	return restore
}

func TestRecordCommitFaultsPreserveLastAcknowledgement(t *testing.T) {
	for _, phase := range []string{"sync-enospc", "sync-eio", "record-sync", "head-sync", "snapshot-rename", "head-rename"} {
		t.Run(phase, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("3", 32)
			first := localPut(s, token, id, "*", "acknowledged")
			restore := injectCommitFault(t, phase)
			w := localPut(s, token, id, first.Header().Get("ETag"), "unacknowledged")
			if w.Code != 500 {
				t.Fatalf("failure returned %d", w.Code)
			}
			restore()
			if err := startupCleanup(s.root); err != nil {
				t.Fatal(err)
			}
			checkStorage(t, s)
			restarted := restart(t, s)
			// Read through the handler directly; changing the httptest Server's live
			// Handler is unnecessary and would race on a real concurrent connection.
			r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
			requestHeaders(r, token, "")
			got := httptest.NewRecorder()
			restarted.ServeHTTP(got, r)
			if got.Code != 200 || snapshotBody(got.Body.Bytes()) != "acknowledged" || got.Header().Get("ETag") != first.Header().Get("ETag") {
				t.Fatalf("lost last ack: %d %s", got.Code, got.Body)
			}
		})
	}
}

func TestRecordHeadRejectsTearsTamperingAndMissingTargets(t *testing.T) {
	for _, fault := range []string{"truncated", "bit", "version", "missing", "traversal", "head-garbage", "head-key"} {
		t.Run(fault, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("4", 32)
			localPut(s, token, id, "*", "authenticated-encrypted-client-payload")
			dir := filepath.Join(s.root, "vaults", id)
			headPath := filepath.Join(dir, "head")
			h, err := readHead(dir)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, h.record)
			switch fault {
			case "truncated":
				err = os.Truncate(path, 7)
			case "bit":
				f, e := os.OpenFile(path, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, err = f.WriteAt([]byte{0}, 0)
				f.Close()
			case "version":
				// A valid record under a name that is not its digest.
				target := strings.Repeat("0", 64) + ".vault"
				err = os.Rename(path, filepath.Join(dir, target))
				if err == nil {
					err = os.WriteFile(headPath, headBytes(target, h.writeKey), 0600)
				}
			case "missing":
				err = os.Remove(path)
			case "traversal":
				err = os.WriteFile(headPath, headBytes("../"+h.record, h.writeKey), 0600)
			case "head-garbage":
				err = os.WriteFile(headPath, []byte("not a head"), 0600)
			case "head-key":
				err = os.WriteFile(headPath, []byte(headMagic+"\n"+h.record+"\nshort\n"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if index, err := loadIndex(s.root); err != nil || index[id] == nil || index[id].err == nil {
				t.Fatalf("corrupt head treated as valid/absent: %v", err)
			}
			// Startup cleanup must retain evidence of corruption and all other records.
			if err := startupCleanup(s.root); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(headPath); err != nil {
				t.Fatal(err)
			}
			// The index is verified once, at startup: after a restart the
			// vault is neither served, listed nor overwritten.
			s = restart(t, s)
			if w := localPut(s, token, id, "*", "overwrite-corruption"); w.Code != 500 {
				t.Fatalf("corruption overwritten: %d", w.Code)
			}
			if w := chainGet(s, token, id, ""); w.Code != 500 {
				t.Fatalf("corruption served: %d", w.Code)
			}
			r := httptest.NewRequest("GET", "/v1/vaults", nil)
			requestHeaders(r, token, "")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 500 {
				t.Fatalf("corruption listed: %d", w.Code)
			}
		})
	}
}

func TestRecordRetentionFailureIsRetriedAndRestartSafe(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.keep = 1
	id := strings.Repeat("6", 32)
	first := localPut(s, token, id, "*", "old")
	remove := removeSnapshot
	removeSnapshot = func(string) error { return syscall.EIO }
	t.Cleanup(func() { removeSnapshot = remove })
	next := localPut(s, token, id, first.Header().Get("ETag"), "current")
	if next.Code != 200 {
		t.Fatal(next.Code)
	}
	checkStorage(t, s)
	removeSnapshot = remove
	last := localPut(s, token, id, next.Header().Get("ETag"), "newest")
	if last.Code != 200 {
		t.Fatal(last.Code)
	}
	checkStorage(t, s)
	files, err := filepath.Glob(filepath.Join(s.root, "vaults", id, "*.vault"))
	if err != nil || len(files) != 1 {
		t.Fatalf("prune retry: %v %v", files, err)
	}
}

func TestLosingCASWriterDoesNotSyncItsStagedBody(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("7", 32)
	base := localPut(s, token, id, "*", "base").Header().Get("ETag")
	reader := &gatedReader{Reader: strings.NewReader("loser"), entered: make(chan struct{}), release: make(chan struct{})}
	defer close(reader.release)
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id, reader)
	r.ContentLength = int64(len("loser"))
	requestHeaders(r, token, base)
	result := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(result, r); close(done) }()
	await(t, reader.entered)
	if w := localPut(s, token, id, base, "winner"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	flush := syncFile
	syncFile = func(*os.File) error { t.Error("CAS loser synced ciphertext"); return syscall.EIO }
	t.Cleanup(func() { syncFile = flush })
	reader.release <- struct{}{}
	await(t, done)
	if result.Code != 412 {
		t.Fatal(result.Code)
	}
	checkStorage(t, s)
}
