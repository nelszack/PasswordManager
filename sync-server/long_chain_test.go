package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// longChain commits an anchor big enough for n deltas and n deltas on it,
// returning the head after each record (anchor first).
func longChain(t testing.TB, s *server, token, id string, n int) []string {
	t.Helper()
	heads := []string{etag(localPut(s, token, id, "*", strings.Repeat("x", 1<<20)))}
	for i := 1; i <= n; i++ {
		w := deltaPut(s, token, id, heads[i-1], fmt.Sprintf("edit %05d", i))
		if w.Code != 200 {
			t.Fatalf("delta %d: %d %s", i, w.Code, w.Body)
		}
		heads = append(heads, etag(w))
	}
	return heads
}

// openFiles counts this process's open descriptors (-1 where unknown).
func openFiles() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

// fdRecorder records the most descriptors open while a response is written.
type fdRecorder struct {
	*httptest.ResponseRecorder
	most int
}

func (w *fdRecorder) Write(p []byte) (int, error) {
	w.most = max(w.most, openFiles())
	return w.ResponseRecorder.Write(p)
}

// A chain of maxChain deltas commits, downloads whole or from any point,
// survives a restart's verification and is removed by the next snapshot. A
// download holds a few descriptors whatever the chain's length.
func TestAChainOfMaxChainDeltas(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("c", 32)
	heads := longChain(t, s, token, id, maxChain)
	if w := deltaPut(s, token, id, heads[maxChain], "one too many"); w.Code != 409 || !strings.Contains(w.Body.String(), "chain is full") {
		t.Fatalf("delta past maxChain: %d %s", w.Code, w.Body)
	}
	before := openFiles()
	r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	w := &fdRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, r)
	parts := parseChain(t, w.ResponseRecorder)
	if len(parts) != maxChain+1 || parts[0].kind != 1 || parts[maxChain].body != fmt.Sprintf("edit %05d", maxChain) {
		t.Fatalf("whole chain: %d parts", len(parts))
	}
	if runtime.GOOS == "linux" && w.most-before > 3 {
		t.Fatalf("a download of %d records held %d descriptors", len(parts), w.most-before)
	}
	if parts := parseChain(t, chainGet(s, token, id, heads[1000])); len(parts) != maxChain-1000 || parts[0].body != "edit 01001" {
		t.Fatalf("chain after delta 1000: %d parts", len(parts))
	}
	restarted := restart(t, s)
	if got := restarted.state(id); got == nil || got.err != nil || len(got.records) != maxChain+1 || got.head().Version != unquote(heads[maxChain]) {
		t.Fatalf("restart did not verify the chain: %+v", got)
	}
	if w := localPut(restarted, token, id, heads[maxChain], "compacted"); w.Code != 200 {
		t.Fatalf("snapshot after a full chain: %d", w.Code)
	}
	if deltas := vaultFiles(t, restarted, id, "*.delta"); len(deltas) != 0 {
		t.Fatalf("%d superseded deltas kept", len(deltas))
	}
	checkStorage(t, restarted)
}

// A download in progress keeps its chain: a snapshot committed meanwhile
// defers removing the superseded deltas until the download ends.
func TestADownloadKeepsItsChainThroughACompaction(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	heads := longChain(t, s, token, id, 40)
	streaming, resume := make(chan struct{}), make(chan struct{})
	s.commitHook = func(point string, r *http.Request) {
		if point == "streaming" && r.Header.Get("If-None-Match") == heads[0] {
			close(streaming)
			<-resume
		}
	}
	download := make(chan *httptest.ResponseRecorder)
	go func() { download <- chainGet(s, token, id, heads[0]) }()
	await(t, streaming)
	if w := localPut(s, token, id, heads[40], "compacted"); w.Code != 200 {
		t.Fatalf("snapshot during a download: %d", w.Code)
	}
	if got := len(vaultFiles(t, s, id, "*.delta")); got != 40 {
		t.Fatalf("pruned a streaming chain: %d deltas left", got)
	}
	close(resume)
	parts := parseChain(t, <-download)
	if len(parts) != 40 || parts[39].body != "edit 00040" {
		t.Fatalf("download across a compaction: %d parts", len(parts))
	}
	if deltas := vaultFiles(t, s, id, "*.delta"); len(deltas) != 0 {
		t.Fatalf("superseded deltas outlived the download: %v", deltas)
	}
	s.mu.Lock()
	pinned, left := len(s.pins), len(s.leftover)
	s.mu.Unlock()
	if pinned != 0 || left != 0 {
		t.Fatalf("pins left: %d pinned, %d with superseded chains", pinned, left)
	}
	checkStorage(t, s)
}

// BenchmarkLongChain commits maxChain deltas one by one and downloads each
// new delta after it, as a second device does, and reports the median cost
// of the first and of the last 64: per-commit and per-download work must not
// grow with the chain. The fsync variant measures it as deployed; the other
// exposes the CPU and filesystem work that fsync would hide.
func BenchmarkLongChain(b *testing.B) {
	for _, durable := range []bool{true, false} {
		name := "fsync"
		if !durable {
			name = "no-fsync"
		}
		b.Run(name, func(b *testing.B) {
			if !durable {
				skipDurability(b)
			}
			var commits, downloads [maxChain]time.Duration
			for i := 0; i < b.N; i++ {
				s, _, token := fixture(b)
				id := randomID()
				base := etag(localPut(s, token, id, "*", strings.Repeat("x", 1<<20)))
				for n := 0; n < maxChain; n++ {
					start := time.Now()
					w := deltaPut(s, token, id, base, fmt.Sprintf("edit %05d", n))
					commits[n] += time.Since(start)
					if w.Code != 200 {
						b.Fatal(w.Code)
					}
					previous := base
					base = etag(w)
					start = time.Now()
					if w := chainGet(s, token, id, previous); w.Code != 200 {
						b.Fatal(w.Code)
					}
					downloads[n] += time.Since(start)
				}
			}
			median := func(d []time.Duration) float64 {
				d = append([]time.Duration(nil), d...)
				sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
				return float64(d[len(d)/2]) / float64(b.N) / 1e3
			}
			b.ReportMetric(median(commits[:64]), "first64-commit-µs")
			b.ReportMetric(median(commits[maxChain-64:]), "last64-commit-µs")
			b.ReportMetric(median(downloads[:64]), "first64-get-µs")
			b.ReportMetric(median(downloads[maxChain-64:]), "last64-get-µs")
		})
	}
}

// gatedDownloads holds chain downloads at "streaming", each by the version
// it names in If-None-Match, until released.
type gatedDownloads struct {
	mu    sync.Mutex
	gates map[string]chan struct{}
}

func gateDownloads(s *server) *gatedDownloads {
	g := &gatedDownloads{gates: map[string]chan struct{}{}}
	s.commitHook = func(point string, r *http.Request) {
		if point != "streaming" {
			return
		}
		g.mu.Lock()
		gate := g.gates[r.Header.Get("If-None-Match")]
		g.mu.Unlock()
		if gate != nil {
			gate <- struct{}{} // Streaming.
			<-gate             // Released.
		}
	}
	return g
}

// start begins a download of the records after since, held once it has
// pinned its chain; finish releases it and returns its response.
func (g *gatedDownloads) start(t *testing.T, s *server, token, id, since string) (finish func() *httptest.ResponseRecorder) {
	t.Helper()
	gate := make(chan struct{})
	g.mu.Lock()
	g.gates[since] = gate
	g.mu.Unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- chainGet(s, token, id, since) }()
	select {
	case <-gate:
	case <-time.After(5 * time.Second):
		t.Fatal("download did not start streaming")
	}
	return func() *httptest.ResponseRecorder {
		gate <- struct{}{}
		select {
		case w := <-done:
			return w
		case <-time.After(5 * time.Second):
			t.Fatal("download did not finish")
			return nil
		}
	}
}

// generation commits a new snapshot after base and n deltas on it,
// returning its anchor and head.
func generation(t *testing.T, s *server, token, id, base string, n int, body string) (anchor, head string) {
	t.Helper()
	w := localPut(s, token, id, base, body)
	if w.Code != 200 {
		t.Fatalf("snapshot: %d %s", w.Code, w.Body)
	}
	anchor = etag(w)
	head = anchor
	for i := 0; i < n; i++ {
		w := deltaPut(s, token, id, head, fmt.Sprintf("%s delta %d", body[:8], i))
		if w.Code != 200 {
			t.Fatalf("delta: %d %s", w.Code, w.Body)
		}
		head = etag(w)
	}
	return anchor, head
}

// chainsOnDisk lists the anchors of the vault's delta files.
func chainsOnDisk(s *server, id string) []string {
	var anchors []string
	seen := map[string]bool{}
	deltas, _ := retainedDeltas(filepath.Join(s.root, "vaults", id))
	for _, h := range deltas {
		if h != nil && !seen[h.anchor] {
			seen[h.anchor] = true
			anchors = append(anchors, `"`+h.anchor+`"`)
		}
	}
	sort.Strings(anchors)
	return anchors
}

func sorted(versions ...string) []string {
	versions = append([]string(nil), versions...)
	sort.Strings(versions)
	return versions
}

// Overlapping downloads keep only the chains they read: each superseded
// chain goes when its own last download ends, even while a download of a
// later one still runs, so five generations never pile up.
func TestOnlyChainsBeingReadOutliveTheirSupersession(t *testing.T) {
	s, _, token := fixture(t)
	gates := gateDownloads(s)
	id := strings.Repeat("e", 32)
	anchor, head := generation(t, s, token, id, "*", 3, fmt.Sprintf("gen %04d %s", 0, strings.Repeat("x", 2000)))
	finish := gates.start(t, s, token, id, anchor)
	for gen := 1; gen <= 5; gen++ {
		next, nextHead := generation(t, s, token, id, head, 3, fmt.Sprintf("gen %04d %s", gen, strings.Repeat("x", 2000)))
		if got, want := chainsOnDisk(s, id), sorted(anchor, next); !slices.Equal(got, want) {
			t.Fatalf("generation %d: chains %v, want the one read and the current one %v", gen, got, want)
		}
		// A download of the new chain starts before the old one ends.
		nextFinish := gates.start(t, s, token, id, next)
		if parts := parseChain(t, finish()); len(parts) != 3 {
			t.Fatalf("download of generation %d: %d parts", gen-1, len(parts))
		}
		if got, want := chainsOnDisk(s, id), []string{next}; !slices.Equal(got, want) {
			t.Fatalf("after generation %d's download: chains %v, want %v", gen-1, got, want)
		}
		anchor, head, finish = next, nextHead, nextFinish
	}
	finish()
	if got := chainsOnDisk(s, id); !slices.Equal(got, []string{anchor}) {
		t.Fatalf("chains left: %v", got)
	}
	s.mu.Lock()
	pinned, left := len(s.pins), len(s.leftover)
	s.mu.Unlock()
	if pinned != 0 || left != 0 {
		t.Fatalf("pins left: %d pinned, %d with superseded chains", pinned, left)
	}
	checkStorage(t, s)
}

// Which chains downloads read is not kept across a restart, and nothing
// reads one at startup: it removes every chain but the current one, even
// when the superseded chain's anchor is still retained history.
func TestStartupRemovesEveryChainButTheCurrentOne(t *testing.T) {
	s, _, token := fixture(t)
	gates := gateDownloads(s)
	id := strings.Repeat("f", 32)
	old, head := generation(t, s, token, id, "*", 3, "gen 0000 "+strings.Repeat("x", 2000))
	finish := gates.start(t, s, token, id, old)
	current, _ := generation(t, s, token, id, head, 2, "gen 0001 "+strings.Repeat("x", 2000))
	if got := chainsOnDisk(s, id); !slices.Equal(got, sorted(old, current)) {
		t.Fatalf("chains before the restart: %v", got)
	}
	// The server stops while the download runs.
	if err := startupCleanup(s.root); err != nil {
		t.Fatal(err)
	}
	if got := chainsOnDisk(s, id); !slices.Equal(got, []string{current}) {
		t.Fatalf("chains after startup: %v, want only %s", got, current)
	}
	if _, err := os.Stat(filepath.Join(s.root, "vaults", id, unquote(old)+".vault")); err != nil {
		t.Fatalf("retained history removed: %v", err)
	}
	restarted := restart(t, s)
	if parts := parseChain(t, chainGet(restarted, token, id, "")); len(parts) != 3 {
		t.Fatalf("current chain after the restart: %d parts", len(parts))
	}
	finish() // The stopped server's download fails; nothing reads it.
}

// Space held by a chain a download still reads is freed when it ends: an
// upload that only fits then is asked to retry (503), not refused as if
// the disk were full (507), and fits once the download is done.
func TestAChainBeingReadMakesAFullDiskAskToRetry(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.keep = 1 // No history to reclaim: only the superseded chain.
	gates := gateDownloads(s)
	id, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	old, head := generation(t, s, token, id, "*", 3, "gen 0000 "+strings.Repeat("x", 4000))
	finish := gates.start(t, s, token, id, old)
	generation(t, s, token, id, head, 0, "gen 0001 "+strings.Repeat("x", 4000))
	var held int64
	deltas, _ := retainedDeltas(filepath.Join(s.root, "vaults", id))
	for name := range deltas {
		info, err := os.Stat(filepath.Join(s.root, "vaults", id, name))
		if err != nil {
			t.Fatal(err)
		}
		held += info.Size()
	}
	if held == 0 {
		t.Fatal("the superseded chain is not on disk")
	}
	simulateDisk(t, s, 1<<20)
	free, err := diskFree(s.root)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("y", 1000)
	s.limits.minFree = free - int64(len(body)+maxHeadBytes) + held/2
	if w := localPut(s, token, other, "*", body); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("upload while a download holds space: %d %s", w.Code, w.Body)
	}
	if parts := parseChain(t, finish()); len(parts) != 3 {
		t.Fatalf("download of the superseded chain: %d parts", len(parts))
	}
	if w := localPut(s, token, other, "*", body); w.Code != 200 {
		t.Fatalf("upload after the download ended: %d %s", w.Code, w.Body)
	}
	checkStorage(t, s)
}
