package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// skipDurability makes commits skip fsync, so tests that build chains of
// thousands of records stay fast. What a commit writes is unchanged.
func skipDurability(t testing.TB) {
	file, dir := syncFile, syncDirectory
	syncFile = func(*os.File) error { return nil }
	syncDirectory = func(string) error { return nil }
	t.Cleanup(func() { syncFile, syncDirectory = file, dir })
}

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
	skipDurability(t)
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
	skipDurability(t)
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
	pinned, owed := len(s.streams), len(s.prunesOwed)
	s.mu.Unlock()
	if pinned != 0 || owed != 0 {
		t.Fatalf("pins left: %d streaming, %d owed", pinned, owed)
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
