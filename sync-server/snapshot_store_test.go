package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func checkAccounting(t *testing.T, s *server) {
	t.Helper()
	actual, err := directoryUsage(filepath.Join(s.root, "vaults"))
	s.mu.Lock()
	used, reserved := s.used, s.reserved
	s.mu.Unlock()
	if err != nil || actual != used || reserved != 0 {
		t.Fatalf("used %d actual %d reserved %d: %v", used, actual, reserved, err)
	}
	restarted, err := newServer(s.root, s.budget, s.keep)
	if err != nil || restarted.used != actual {
		t.Fatalf("restart usage: %+v %v", restarted, err)
	}
}

func TestRecordCommitBarriersAndWireRepresentation(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("1", 32)
	flushFile, flushDir := syncFile, syncDirectory
	var files int
	var dirs []string
	syncFile = func(f *os.File) error { files++; return flushFile(f) }
	syncDirectory = func(dir string) error { dirs = append(dirs, dir); return flushDir(dir) }
	t.Cleanup(func() { syncFile, syncDirectory = flushFile, flushDir })
	first := localPut(s, token, id, "*", "opaque")
	if first.Code != 200 || files != 1 || len(dirs) != 2 {
		t.Fatalf("first commit: %d files %d dirs %v", first.Code, files, dirs)
	}
	files, dirs = 0, nil
	next := localPut(s, token, id, first.Header().Get("ETag"), "next-ciphertext")
	if next.Code != 200 || files != 1 || len(dirs) != 1 || dirs[0] != filepath.Join(s.root, "vaults", id) {
		t.Fatalf("repeat commit: %d files %d dirs %v", next.Code, files, dirs)
	}
	var wire map[string]any
	if err := json.Unmarshal(next.Body.Bytes(), &wire); err != nil || len(wire) != 2 || wire["size"] != float64(len("next-ciphertext")) {
		t.Fatalf("HTTP shape: %s %v", next.Body, err)
	}
	headBytes, err := os.ReadFile(filepath.Join(s.root, "vaults", id, "head.json"))
	var oldHead snapshot
	if err != nil || json.Unmarshal(headBytes, &oldHead) == nil {
		t.Fatal("older server must reject v2 storage")
	}
	checkAccounting(t, s)
}

func TestCommitAcknowledgementWaitsForEachBarrier(t *testing.T) {
	for _, barrier := range []string{"data", "head"} {
		t.Run(barrier, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("2", 32)
			base := localPut(s, token, id, "*", "initial").Header().Get("ETag")
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			flushFile, flushDir := syncFile, syncDirectory
			if barrier == "data" {
				syncFile = func(f *os.File) error { close(entered); <-release; return flushFile(f) }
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
	case "directory-sync":
		syncDirectory = func(string) error { return syscall.EIO }
	case "snapshot-rename", "delta-rename", "head-rename":
		renameSnapshot = func(from, to string) error {
			if (phase == "head-rename") == strings.HasSuffix(to, "head.json") {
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
	for _, phase := range []string{"sync-enospc", "sync-eio", "snapshot-rename", "head-rename"} {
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
			if err := removeAbandoned(s.root); err != nil {
				t.Fatal(err)
			}
			checkAccounting(t, s)
			restarted, err := newServer(s.root, s.budget, s.keep)
			if err != nil {
				t.Fatal(err)
			}
			// Read through the handler directly; changing the httptest Server's live
			// Handler is unnecessary and would race on a real concurrent connection.
			r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
			requestHeaders(r, token, "")
			got := httptest.NewRecorder()
			restarted.ServeHTTP(got, r)
			if got.Code != 200 || got.Body.String() != "acknowledged" || got.Header().Get("ETag") != first.Header().Get("ETag") {
				t.Fatalf("lost last ack: %d %s", got.Code, got.Body)
			}
		})
	}
}

func TestRecordHeadRejectsTearsTamperingAndMissingTargets(t *testing.T) {
	for _, fault := range []string{"truncated-header", "truncated-body", "metadata-bit", "version", "missing", "traversal"} {
		t.Run(fault, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("4", 32)
			localPut(s, token, id, "*", "authenticated-encrypted-client-payload")
			dir := filepath.Join(s.root, "vaults", id)
			headPath := filepath.Join(dir, "head.json")
			target, err := os.Readlink(headPath)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, target)
			switch fault {
			case "truncated-header":
				err = os.Truncate(path, 7)
			case "truncated-body":
				err = os.Truncate(path, recordHeaderSize+1)
			case "metadata-bit":
				f, e := os.OpenFile(path, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, err = f.WriteAt([]byte{0}, 0)
				f.Close()
			case "version":
				target = strings.Repeat("0", 32) + ".vault"
				err = os.Rename(path, filepath.Join(dir, target))
				if err == nil {
					err = os.Remove(headPath)
				}
				if err == nil {
					err = os.Symlink(target, headPath)
				}
			case "missing":
				err = os.Remove(path)
			case "traversal":
				err = os.Remove(headPath)
				if err == nil {
					err = os.Symlink("../"+target, headPath)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.head(id); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Fatalf("corrupt head treated as valid/absent: %v", err)
			}
			// Startup cleanup must retain evidence of corruption and all other records.
			if err := removeAbandoned(s.root); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(headPath); err != nil {
				t.Fatal(err)
			}
			if w := localPut(s, token, id, "*", "overwrite-corruption"); w.Code != 500 {
				t.Fatalf("corruption overwritten: %d", w.Code)
			}
		})
	}
}

func TestRecordRetentionFailureRemainsAccountedAndRestartSafe(t *testing.T) {
	s, _, token := fixture(t)
	s.keep = 1
	id := strings.Repeat("6", 32)
	first := localPut(s, token, id, "*", "old")
	remove := removeSnapshot
	removeSnapshot = func(string) error { return syscall.EIO }
	t.Cleanup(func() { removeSnapshot = remove })
	next := localPut(s, token, id, first.Header().Get("ETag"), "current")
	if next.Code != 200 {
		t.Fatal(next.Code)
	}
	checkAccounting(t, s)
	removeSnapshot = remove
	last := localPut(s, token, id, next.Header().Get("ETag"), "newest")
	if last.Code != 200 {
		t.Fatal(last.Code)
	}
	checkAccounting(t, s)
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
	checkAccounting(t, s)
}

func TestRecordDownloadRangeExcludesHeader(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("8", 32)
	localPut(s, token, id, "*", "0123456789")
	r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	r.Header.Set("Range", "bytes=2-5")
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 206 || w.Body.String() != "2345" {
		t.Fatalf("range: %d %q", w.Code, w.Body.String())
	}
}

func localGet(s *server, token, id string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// legacyRead reads a vault the way the previous server binary did.
func legacyRead(dir string) (snapshot, []byte, error) {
	var h snapshot
	b, err := os.ReadFile(filepath.Join(dir, "head.json"))
	if err == nil {
		err = json.Unmarshal(b, &h)
	}
	if err != nil {
		return h, nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, h.Version+".vault"))
	if err == nil && int64(len(data)) != h.Size {
		err = errors.New("invalid snapshot")
	}
	return h, data, err
}

func TestLegacyMigrationAndOfflineRollbackPreserveVersionsCiphertextAndHistory(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("5", 32)
	dir := filepath.Join(s.root, "vaults", id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := snapshot{Version: strings.Repeat("a", 32), Size: 6}
	if err := os.WriteFile(filepath.Join(dir, legacy.Version+".vault"), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(legacy)
	if err := atomicWrite(filepath.Join(dir, "head.json"), b); err != nil {
		t.Fatal(err)
	}
	s, err := newServer(s.root, s.budget, s.keep)
	if err != nil {
		t.Fatal(err)
	}
	if got := localGet(s, token, id); got.Code != 200 || got.Body.String() != "legacy" || got.Header().Get("ETag") != `"`+legacy.Version+`"` {
		t.Fatalf("legacy read: %d %q", got.Code, got.Body)
	}
	base := `"` + legacy.Version + `"`
	versions := map[string]string{legacy.Version: "legacy"}
	for _, contents := range []string{"first-v2", "second-v2"} {
		w := localPut(s, token, id, base, contents)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		base = w.Header().Get("ETag")
		versions[strings.Trim(base, `"`)] = contents
	}
	if _, _, err := legacyRead(dir); err == nil {
		t.Fatal("older server must refuse v2 storage")
	}
	for run := 0; run < 2; run++ { // Rerunning a completed rollback is a no-op.
		if err := s.rollbackStorage(); err != nil {
			t.Fatal(err)
		}
	}
	h, data, err := legacyRead(dir)
	if err != nil || `"`+h.Version+`"` != base || string(data) != "second-v2" {
		t.Fatalf("rolled-back head: %+v %q %v", h, data, err)
	}
	if info, err := os.Lstat(filepath.Join(dir, "head.json")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("head is not a regular file: %v", err)
	}
	retained, err := filepath.Glob(filepath.Join(dir, "*.vault"))
	if err != nil || len(retained) != 3 {
		t.Fatalf("rollback history: %v %v", retained, err)
	}
	for _, path := range retained {
		data, err := os.ReadFile(path)
		version := strings.TrimSuffix(filepath.Base(path), ".vault")
		if err != nil || versions[version] != string(data) {
			t.Fatalf("history %s: %q %v", version, data, err)
		}
	}
	restarted, err := newServer(s.root, s.budget, s.keep)
	if err != nil {
		t.Fatal(err)
	}
	checkAccounting(t, restarted)
	if got := localGet(restarted, token, id); got.Code != 200 || got.Body.String() != "second-v2" || got.Header().Get("ETag") != base {
		t.Fatalf("read after rollback: %d %q", got.Code, got.Body)
	}
	// Clients keep syncing against the unchanged version; this migrates again.
	if w := localPut(restarted, token, id, base, "after-rollback"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	checkAccounting(t, restarted)
}

func TestInterruptedRollbackIsServedAndCanBeRetried(t *testing.T) {
	for _, phase := range []string{"head-dir-sync", "unwrap-sync", "unwrap-rename"} {
		t.Run(phase, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("9", 32)
			dir := filepath.Join(s.root, "vaults", id)
			first := localPut(s, token, id, "*", "older-payload")
			current := localPut(s, token, id, first.Header().Get("ETag"), "rollback-payload")
			etag := current.Header().Get("ETag")
			flushFile, flushDir, rename := syncFile, syncDirectory, renameSnapshot
			switch phase {
			case "head-dir-sync":
				syncDirectory = func(string) error { return syscall.EIO }
			case "unwrap-sync":
				syncFile = func(*os.File) error { return syscall.ENOSPC }
			case "unwrap-rename":
				renameSnapshot = func(string, string) error { return syscall.ENOSPC }
			}
			err := s.rollbackStorage()
			syncFile, syncDirectory, renameSnapshot = flushFile, flushDir, rename
			if err == nil {
				t.Fatal("fault not injected")
			}
			if err := removeAbandoned(s.root); err != nil {
				t.Fatal(err)
			}
			restarted, err := newServer(s.root, s.budget, s.keep)
			if err != nil {
				t.Fatal(err)
			}
			checkAccounting(t, restarted)
			// The interrupted state is still served correctly by this binary.
			if got := localGet(restarted, token, id); got.Code != 200 || got.Body.String() != "rollback-payload" || got.Header().Get("ETag") != etag {
				t.Fatalf("interrupted rollback read: %d %q", got.Code, got.Body)
			}
			if err := restarted.rollbackStorage(); err != nil {
				t.Fatal(err)
			}
			h, data, err := legacyRead(dir)
			if err != nil || `"`+h.Version+`"` != etag || string(data) != "rollback-payload" {
				t.Fatalf("rollback retry: %+v %q %v", h, data, err)
			}
			older, err := os.ReadFile(filepath.Join(dir, strings.Trim(first.Header().Get("ETag"), `"`)+".vault"))
			if err != nil || string(older) != "older-payload" {
				t.Fatalf("history after retry: %q %v", older, err)
			}
			// Rollback is offline: the next server start recomputes usage.
			final, err := newServer(s.root, s.budget, s.keep)
			if err != nil {
				t.Fatal(err)
			}
			checkAccounting(t, final)
		})
	}
}
