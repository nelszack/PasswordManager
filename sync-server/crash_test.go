package main

import (
	"errors"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// crashModel records what a power loss could leave of one vault directory
// while a commit runs. Contents are durable once their file was flushed, and
// names once their directory was; a rename not flushed yet may be lost, but
// a filesystem never keeps it without the renames made before it in the
// same directory (metadata is journaled in order). A file that was renamed
// without being flushed is left torn.
type crashModel struct {
	t       *testing.T
	s       *server
	dir     string
	mu      sync.Mutex
	flushed map[string]bool   // Staged files, by path.
	durable map[string][]byte // The directory after a power loss, by name.
	renamed []namedFile       // Renames since its last flush, in order.
	check   func(point string, crashed *server)
}

type namedFile struct {
	name string
	data []byte
}

func watchCommit(t *testing.T, s *server, id string, check func(string, *server)) *crashModel {
	m := &crashModel{t: t, s: s, dir: filepath.Join(s.root, "vaults", id), flushed: map[string]bool{}, durable: map[string][]byte{}, check: check}
	files, _ := os.ReadDir(m.dir)
	for _, f := range files {
		if b, err := os.ReadFile(filepath.Join(m.dir, f.Name())); err == nil {
			m.durable[f.Name()] = b
		}
	}
	flush, rename, dirSync := syncFile, renameSnapshot, syncDirectory
	// The servers started on crash states flush their own directories.
	ours := func(path string) bool { return strings.HasPrefix(path, s.root+string(filepath.Separator)) }
	syncFile = func(f *os.File) error {
		err := flush(f)
		if !ours(f.Name()) {
			return err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.flushed[f.Name()] = err == nil
		m.crash("flushed the " + stagedKind(f))
		return err
	}
	renameSnapshot = func(from, to string) error {
		if !ours(to) {
			return rename(from, to)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		b, err := os.ReadFile(from)
		if err != nil {
			t.Error(err)
		}
		if !m.flushed[from] {
			b = b[:len(b)/2]
		}
		if err = rename(from, to); err == nil && filepath.Dir(to) == m.dir {
			m.renamed = append(m.renamed, namedFile{filepath.Base(to), b})
			m.crash("renamed " + filepath.Base(to))
		}
		return err
	}
	syncDirectory = func(dir string) error {
		err := dirSync(dir)
		if !ours(dir) {
			return err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if err == nil && dir == m.dir {
			for _, f := range m.renamed {
				m.durable[f.name] = f.data
			}
			m.renamed = nil
			m.crash("flushed the directory")
		}
		return err
	}
	t.Cleanup(func() { syncFile, renameSnapshot, syncDirectory = flush, rename, dirSync })
	return m
}

// crash checks a server started on every state a power loss now could leave.
// The caller holds m.mu.
func (m *crashModel) crash(point string) {
	for kept := 0; kept <= len(m.renamed); kept++ {
		files := maps.Clone(m.durable)
		for _, f := range m.renamed[:kept] {
			files[f.name] = f.data
		}
		root := m.t.TempDir()
		for _, dir := range []string{"devices", "vaults", "permits"} {
			if err := os.CopyFS(filepath.Join(root, dir), os.DirFS(filepath.Join(m.s.root, dir))); err != nil && !errors.Is(err, os.ErrNotExist) {
				m.t.Error(err)
			}
		}
		dir := filepath.Join(root, "vaults", filepath.Base(m.dir))
		_ = os.RemoveAll(dir)
		_ = os.MkdirAll(dir, 0700)
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
				m.t.Error(err)
			}
		}
		crashed, err := newServer(root, m.s.limits)
		if err != nil {
			m.t.Errorf("%s, %d renames kept: %v", point, kept, err)
			continue
		}
		m.check(point, crashed)
	}
}

// A power loss at any point of a commit leaves the vault at the version
// before it or at the new one, whole; and once the upload is acknowledged,
// at the new one. For a first upload "before" is no vault.
func TestEveryCrashPointOfACommitServesTheOldOrTheNewVersion(t *testing.T) {
	for _, kind := range []string{"first", "snapshot", "delta"} {
		t.Run(kind, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("5", 32)
			base, old := "*", ""
			body := "next-snapshot"
			if kind != "first" {
				w := localPut(s, token, id, "*", strings.Repeat("anchor", 200))
				base = w.Header().Get("ETag")
				old = strings.Trim(base, `"`)
				if kind == "delta" {
					body = string(deltaRecord(id, 1, old, old, nil, "change"))
				}
			}
			next := versionOf([]byte(body))
			points, acknowledged := 0, false
			serves := func(point string, crashed *server) {
				points++
				w := chainGet(crashed, token, id, "")
				version := strings.Trim(etag(w), `"`)
				switch {
				case w.Code == 200 && version == next && strings.Contains(w.Body.String(), body):
				case !acknowledged && w.Code == 200 && version == old && old != "":
				case !acknowledged && w.Code == 404 && old == "":
				default:
					t.Errorf("crash after %s: %d %q", point, w.Code, version)
				}
			}
			m := watchCommit(t, s, id, serves)
			var w *httptest.ResponseRecorder
			if kind == "delta" {
				w = deltaPut(s, token, id, base, "change")
			} else {
				w = localPut(s, token, id, base, body)
			}
			if w.Code != 200 {
				t.Fatalf("upload: %d %s", w.Code, w.Body)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			acknowledged = true
			m.crash("the acknowledgement")
			if points < 8 {
				t.Fatalf("only %d crash states", points)
			}
		})
	}
}

// The record and the new head are flushed at the same time: neither flush
// waits for the other, and nothing is renamed before both ended.
func TestACommitFlushesItsRecordAndHeadTogether(t *testing.T) {
	s, _, token := fixture(t)
	flush, rename := syncFile, renameSnapshot
	t.Cleanup(func() { syncFile, renameSnapshot = flush, rename })
	var both sync.WaitGroup
	both.Add(2)
	var mu sync.Mutex
	ended := 0
	syncFile = func(f *os.File) error {
		both.Done()
		met := make(chan struct{})
		go func() { both.Wait(); close(met) }()
		select {
		case <-met:
		case <-time.After(10 * time.Second):
			t.Errorf("the %s was flushed alone", stagedKind(f))
		}
		err := flush(f)
		mu.Lock()
		ended++
		mu.Unlock()
		return err
	}
	renameSnapshot = func(from, to string) error {
		mu.Lock()
		if ended != 2 {
			t.Errorf("renamed %s after %d flushes", filepath.Base(to), ended)
		}
		mu.Unlock()
		return rename(from, to)
	}
	if w := localPut(s, token, strings.Repeat("8", 32), "*", "together"); w.Code != 200 {
		t.Fatalf("upload: %d", w.Code)
	}
}
