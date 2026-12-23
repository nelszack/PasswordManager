package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// startup serves s's storage from a new server, after the startup cleanup
// (newServer) a process start runs.
func startup(t *testing.T, s *server) *server {
	t.Helper()
	return restart(t, s)
}

// startupCleanup runs the startup cleanup alone, on the index a start reads.
func startupCleanup(root string) error {
	index, listings, err := loadStorage(root)
	if err != nil {
		return err
	}
	_, err = removeAbandoned(root, index, listings)
	return err
}

// dirState describes every file under dir: mode, size, modification time
// and content digest.
func dirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		desc := fmt.Sprintf("%v %d %d", info.Mode(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		rel, _ := filepath.Rel(dir, path)
		files[rel] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// startupFixture commits a vault that a healthy startup cleans: a current
// chain (anchor and three deltas), a superseded chain whose anchor is
// retained history, an unreferenced blob past its grace and a staging file.
// It returns the current chain's file names, anchor first.
func startupFixture(t *testing.T, s *server, token, id string) (dir string, current []string) {
	t.Helper()
	dir = filepath.Join(s.root, "vaults", id)
	_, head := generation(t, s, token, id, "*", 2, "gen 0000 "+strings.Repeat("x", 2000))
	superseded := map[string][]byte{}
	deltas, _ := retainedDeltas(dir)
	for name := range deltas {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		superseded[name] = b
	}
	generation(t, s, token, id, head, 3, "gen 0001 "+strings.Repeat("x", 2000))
	// As if the server stopped while a download read the superseded chain.
	for name, b := range superseded {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if w := blobPut(s, token, id, blobID(9), sealedBlob("unreferenced"), testWriteKey); w.Code != 204 {
		t.Fatalf("blob: %d", w.Code)
	}
	old := time.Now().Add(-2 * blobGrace)
	if err := os.Chtimes(filepath.Join(dir, "blobs", blobID(9)), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".pending-stale"), []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, record := range s.state(id).records {
		current = append(current, recordName(record.Version, record.delta))
	}
	return dir, current
}

// flipByte changes one byte of a file in place.
func flipByte(t *testing.T, path string, offset int64) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if offset < 0 {
		offset += int64(len(b))
	}
	b[offset] ^= 0x01
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// A healthy startup removes the superseded chain, the expired blob and the
// staging file, and keeps the current chain and retained history.
func TestStartupCleansAVaultWhoseChainVerifies(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("e", 32)
	dir, current := startupFixture(t, s, token, id)
	if len(chainsOnDisk(s, id)) != 2 {
		t.Fatalf("fixture: chains %v", chainsOnDisk(s, id))
	}
	restarted := startup(t, s)
	if got := chainsOnDisk(s, id); len(got) != 1 || got[0] != `"`+strings.TrimSuffix(current[0], ".vault")+`"` {
		t.Fatalf("chains after startup: %v", got)
	}
	if got := storedBlobs(dir); len(got) != 0 {
		t.Fatalf("expired blob kept: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".pending-stale")); err == nil {
		t.Fatal("staging file kept")
	}
	if got := vaultFiles(t, s, id, "*.vault"); len(got) != 2 {
		t.Fatalf("snapshots after startup: %v", got)
	}
	if parts := parseChain(t, chainGet(restarted, token, id, "")); len(parts) != len(current) {
		t.Fatalf("current chain: %d parts", len(parts))
	}
}

// failingFile is a file whose reads fail with EIO.
type failingFile struct{ readFile }

func (failingFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Err: syscall.EIO}
}
func (failingFile) ReadAt([]byte, int64) (int, error) {
	return 0, &fs.PathError{Op: "read", Err: syscall.EIO}
}

// failReads makes reads of the path match accepts fail with EIO for the
// rest of the test: opening it ("open"), reading it once opened ("read"),
// or listing it ("readdir"). It returns how many reads failed so far.
func failReads(t *testing.T, match func(path string) bool, how string) (failed func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	hit := func() bool {
		mu.Lock()
		n++
		mu.Unlock()
		return true
	}
	open, list := openFile, readDir
	t.Cleanup(func() { openFile, readDir = open, list })
	openFile = func(path string) (readFile, error) {
		if how == "open" && match(path) && hit() {
			return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.EIO}
		}
		f, err := open(path)
		if err == nil && how == "read" && match(path) && hit() {
			return failingFile{f}, nil
		}
		return f, err
	}
	readDir = func(path string) ([]os.DirEntry, error) {
		if how == "readdir" && match(path) && hit() {
			return nil, &fs.PathError{Op: "readdir", Path: path, Err: syscall.EIO}
		}
		return list(path)
	}
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// A vault whose current chain does not verify is kept byte for byte: by
// startup, by every request it refuses, and by reclaiming space for another
// vault. Nothing of it can be trusted to say which records are superseded.
func TestStartupKeepsEveryFileOfAVaultThatFailsVerification(t *testing.T) {
	type damage struct {
		apply func(t *testing.T, dir string, current []string)
		// fail makes reads of the paths it matches fail (failReads), and
		// the vault is rejected with an error that starts with reason.
		fail   func(dir string, current []string) (match func(path string) bool, how string)
		reason string
	}
	last := func(current []string) string { return current[len(current)-1] }
	flip := func(pick func([]string) string, offset int64) func(*testing.T, string, []string) {
		return func(t *testing.T, dir string, current []string) {
			flipByte(t, filepath.Join(dir, pick(current)), offset)
		}
	}
	rewriteHead := func(change func([]byte) []byte) func(*testing.T, string, []string) {
		return func(t *testing.T, dir string, _ []string) {
			path := filepath.Join(dir, "head")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, change(b), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	at := func(pick func(dir string, current []string) string, how string) func(string, []string) (func(string) bool, string) {
		return func(dir string, current []string) (func(string) bool, string) {
			path := pick(dir, current)
			return func(p string) bool { return p == path }, how
		}
	}
	delta := func(dir string, c []string) string { return filepath.Join(dir, c[2]) }
	headFile := func(dir string, _ []string) string { return filepath.Join(dir, "head") }
	cases := map[string]damage{
		"head delta anchor": {apply: flip(last, 28)},
		"head delta prev":   {apply: flip(last, 60)},
		"head delta seq":    {apply: flip(last, 27)},
		"head delta body":   {apply: flip(last, -20)},
		"middle delta":      {apply: flip(func(c []string) string { return c[2] }, -20)},
		"anchor snapshot":   {apply: flip(func(c []string) string { return c[0] }, -1)},
		"head truncated":    {apply: rewriteHead(func(b []byte) []byte { return b[:len(b)/2] })},
		"head empty":        {apply: rewriteHead(func([]byte) []byte { return nil })},
		"head unknown":      {apply: rewriteHead(func(b []byte) []byte { return bytes.Replace(b, []byte(headMagic), []byte("pm-sync head v9"), 1) })},
		"head missing":      {apply: func(t *testing.T, dir string, _ []string) { os.Remove(filepath.Join(dir, "head")) }},
		"middle delta gone": {apply: func(t *testing.T, dir string, c []string) { os.Remove(filepath.Join(dir, c[1])) }},
		"delta open error":  {fail: at(delta, "open"), reason: "invalid record: open"},
		"delta read error":  {fail: at(delta, "read"), reason: "unreadable record: read"},
		"head open error":   {fail: at(headFile, "open"), reason: "unreadable head: open"},
		"head read error":   {fail: at(headFile, "read"), reason: "unreadable head: read"},
		"vault directory unreadable": {
			fail:   at(func(dir string, _ []string) string { return dir }, "readdir"),
			reason: "unreadable vault directory: readdir",
		},
	}
	for name, d := range cases {
		t.Run(name, func(t *testing.T) {
			s, _, token := fixture(t)
			id, other := strings.Repeat("e", 32), strings.Repeat("d", 32)
			dir, current := startupFixture(t, s, token, id)
			anchor := strings.TrimSuffix(current[0], ".vault")
			head := strings.TrimSuffix(last(current), ".delta")
			// Another vault with retained history to reclaim.
			body := strings.Repeat("o", 1000)
			otherFirst := etag(localPut(s, token, other, "*", body))
			time.Sleep(10 * time.Millisecond)
			otherHead := etag(localPut(s, token, other, otherFirst, body+"2"))
			if d.apply != nil {
				d.apply(t, dir, current)
			}
			want := dirState(t, dir)
			failed := func() int { return 1 }
			if d.fail != nil {
				match, how := d.fail(dir, current)
				failed = failReads(t, match, how)
			}
			check := func(step string) {
				t.Helper()
				if got := dirState(t, dir); !maps.Equal(got, want) {
					t.Fatalf("%s changed the damaged vault:\nwant %v\ngot  %v", step, want, got)
				}
			}
			restarted := startup(t, s)
			if failed() == 0 {
				t.Fatal("no read failed")
			}
			check("startup")
			state := restarted.state(id)
			if state == nil || state.err == nil {
				t.Fatalf("damaged vault served: %+v", state)
			}
			if d.fail != nil && (!strings.HasPrefix(state.err.Error(), d.reason) || !errors.Is(state.err, syscall.EIO)) {
				t.Fatalf("rejected for %q, want %q and EIO", state.err, d.reason)
			}

			refused := func(what string, w *httptest.ResponseRecorder) {
				t.Helper()
				if w.Code < 400 {
					t.Fatalf("%s of the damaged vault: %d", what, w.Code)
				}
				check(what)
			}
			refused("download", chainGet(restarted, token, id, ""))
			refused("conditional download", chainGet(restarted, token, id, `"`+head+`"`))
			refused("snapshot", localPut(restarted, token, id, `"`+head+`"`, "overwrite"))
			refused("first snapshot", localPut(restarted, token, id, "*", "overwrite"))
			delta := httptest.NewRequest("PUT", "/v1/vaults/"+id+"/delta",
				bytes.NewReader(deltaRecord(id, uint32(len(current)), anchor, head, nil, "next")))
			requestHeaders(delta, token, `"`+head+`"`)
			w := httptest.NewRecorder()
			restarted.ServeHTTP(w, delta)
			refused("delta", w)
			refused("blob", blobPut(restarted, token, id, blobID(8), sealedBlob("new"), testWriteKey))
			refused("blob download", blobGet(restarted, token, id, blobID(9)))

			// Reclaiming space for the other vault removes its history only.
			simulateDisk(t, restarted, 1<<22)
			free, err := diskFree(restarted.root)
			if err != nil {
				t.Fatal(err)
			}
			restarted.limits.minFree = free - int64(len(body)+maxHeadBytes) + 500
			if w := localPut(restarted, token, other, otherHead, body+"3"); w.Code != 200 {
				t.Fatalf("upload needing reclaim: %d %s", w.Code, w.Body)
			}
			if got := vaultFiles(t, restarted, other, "*.vault"); slices.Contains(got, unquote(otherFirst)+".vault") {
				t.Fatalf("reclaim did not run: other vault keeps %v", got)
			}
			check("reclaim")
		})
	}
}

// Pruning while serving decides by the verified index, not by what a file of
// the current chain says now: a current delta whose header changed on disk
// keeps its file and its blobs when a download's end prunes the chain it
// read.
func TestPruningNeverRemovesTheVerifiedChain(t *testing.T) {
	s, _, token := fixture(t)
	gates := gateDownloads(s)
	id := strings.Repeat("c", 32)
	dir := filepath.Join(s.root, "vaults", id)
	old, head := generation(t, s, token, id, "*", 2, "gen 0000 "+strings.Repeat("x", 2000))
	finish := gates.start(t, s, token, id, old)
	anchor := etag(localPut(s, token, id, head, "gen 0001 "+strings.Repeat("x", 2000)))
	if w := blobPut(s, token, id, blobID(5), sealedBlob("attachment"), testWriteKey); w.Code != 204 {
		t.Fatalf("blob: %d", w.Code)
	}
	first := etag(deltaPut(s, token, id, anchor, "with blob", blobID(5)))
	second := etag(deltaPut(s, token, id, first, "after"))
	stale := time.Now().Add(-2 * blobGrace)
	if err := os.Chtimes(filepath.Join(dir, "blobs", blobID(5)), stale, stale); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{28, deltaFixed} { // Its anchor and blob ID.
		flipByte(t, filepath.Join(dir, unquote(first)+".delta"), offset)
	}
	if parts := parseChain(t, finish()); len(parts) != 2 {
		t.Fatalf("download of the superseded chain: %d parts", len(parts))
	}
	var deltas []string
	retained, _ := retainedDeltas(dir)
	for name := range retained {
		deltas = append(deltas, name)
	}
	if want := sorted(unquote(first)+".delta", unquote(second)+".delta"); !slices.Equal(sorted(deltas...), want) {
		t.Fatalf("deltas after the download: %v, want %v", deltas, want)
	}
	if got := storedBlobs(dir); !slices.Equal(got, []string{blobID(5)}) {
		t.Fatalf("blobs after the download: %v", got)
	}
}

// Startup removes nothing it could not read: a superseded delta that cannot
// be opened stays, and so does every blob, since that delta may declare it.
// The rest of the cleanup still runs, and the next start finishes it.
func TestStartupRemovesNothingItCouldNotRead(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("e", 32)
	dir, current := startupFixture(t, s, token, id)
	deltas, _ := retainedDeltas(dir)
	var superseded []string
	for name := range deltas {
		if !slices.Contains(current, name) {
			superseded = append(superseded, name)
		}
	}
	if len(superseded) != 2 {
		t.Fatalf("fixture: superseded %v", superseded)
	}
	unreadable := filepath.Join(dir, superseded[0])
	open, list := openFile, readDir
	failed := failReads(t, func(path string) bool { return path == unreadable }, "open")
	restarted := startup(t, s)
	openFile, readDir = open, list
	if failed() == 0 {
		t.Fatal("no read failed")
	}
	if _, err := os.Stat(unreadable); err != nil {
		t.Fatalf("unreadable delta removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, superseded[1])); err == nil {
		t.Fatal("readable superseded delta kept")
	}
	if got := storedBlobs(dir); len(got) != 1 {
		t.Fatalf("blobs collected beside an unreadable delta: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".pending-stale")); err == nil {
		t.Fatal("staging file kept")
	}
	restart(t, restarted)
	if _, err := os.Stat(unreadable); err == nil {
		t.Fatal("superseded delta kept once readable")
	}
	if got := storedBlobs(dir); len(got) != 0 {
		t.Fatalf("expired blob kept once every delta is readable: %v", got)
	}
}
