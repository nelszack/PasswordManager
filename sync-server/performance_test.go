package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Version 2 adds realistic ciphertext sizes, production admission (16 slots;
// one credential stands in for 16 devices), CAS collisions and individual
// request latency.
func BenchmarkUploadV2(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20, 8 << 20} {
		b.Run(fmt.Sprintf("bytes-%d", size), func(b *testing.B) {
			for _, mode := range []string{"single", "distinct-16", "same-vault-16"} {
				b.Run(mode, func(b *testing.B) { benchmarkUploadV2(b, size, mode) })
			}
		})
	}
}

func benchmarkUploadV2(b *testing.B, size int, mode string) {
	s, _, token := fixture(b)
	s.deviceTransfers = transferSlots // One credential stands in for 16 devices.
	payload := bytes.Repeat([]byte("x"), size)
	// Versions are content addresses, so every upload needs distinct bytes:
	// repeating one body would re-commit the head's own version, and in
	// same-vault-16 every writer of a round would match it. A counter in the
	// first 8 bytes makes each upload a new version without copying payload.
	var uploads atomic.Uint64
	body := func() io.Reader {
		var prefix [8]byte
		binary.BigEndian.PutUint64(prefix[:], uploads.Add(1))
		return io.MultiReader(bytes.NewReader(prefix[:]), bytes.NewReader(payload[8:]))
	}
	put := func(path, base string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", path, body())
		r.ContentLength = int64(size)
		requestHeaders(r, token, base)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	path := "/v1/vaults/" + randomID()
	base := "*"
	latencies := make([]int64, 0, b.N)
	var latencyMu sync.Mutex
	record := func(start time.Time) {
		ns := time.Since(start).Nanoseconds()
		latencyMu.Lock()
		latencies = append(latencies, ns)
		latencyMu.Unlock()
	}
	b.ReportAllocs()
	b.SetBytes(int64(size))
	b.ResetTimer()
	switch mode {
	case "single":
		for i := 0; i < b.N; i++ {
			start := time.Now()
			w := put(path, base)
			record(start)
			if w.Code != 200 {
				b.Fatal(w.Code)
			}
			base = w.Header().Get("ETag")
		}
	case "distinct-16":
		// Fixed concurrency independent of GOMAXPROCS; admission is unchanged.
		var wg sync.WaitGroup
		for worker := 0; worker < 16; worker++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				path, base := "/v1/vaults/"+randomID(), "*"
				for i := worker; i < b.N; i += 16 {
					start := time.Now()
					w := put(path, base)
					record(start)
					if w.Code != 200 {
						b.Errorf("upload: %d", w.Code)
						return
					}
					base = w.Header().Get("ETag")
				}
			}(worker)
		}
		wg.Wait()
	case "same-vault-16":
		// A round is 16 simultaneous uploads of one base, exactly one successful
		// CAS commit. Gate the first body read so all requests pass the initial CAS.
		for i := 0; i < b.N; i++ {
			release := make(chan struct{})
			entered := make(chan struct{}, 16)
			results := make(chan *httptest.ResponseRecorder, 16)
			for worker := 0; worker < 16; worker++ {
				go func() {
					reader := &benchmarkGate{Reader: body(), entered: entered, release: release}
					r := httptest.NewRequest("PUT", path, reader)
					r.ContentLength = int64(size)
					requestHeaders(r, token, base)
					w := httptest.NewRecorder()
					start := time.Now()
					s.ServeHTTP(w, r)
					record(start)
					results <- w
				}()
			}
			for worker := 0; worker < 16; worker++ {
				<-entered
			}
			close(release)
			successes := 0
			next := ""
			for worker := 0; worker < 16; worker++ {
				w := <-results
				switch w.Code {
				case 200:
					successes++
					next = w.Header().Get("ETag")
				case 412:
				default:
					b.Fatalf("upload: %d", w.Code)
				}
			}
			if successes != 1 {
				b.Fatalf("committed %d writers", successes)
			}
			base = next
		}
	}
	b.StopTimer()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	if len(latencies) > 0 {
		b.ReportMetric(float64(latencies[(len(latencies)-1)/2]), "p50-ns/request")
		b.ReportMetric(float64(latencies[(len(latencies)-1)*95/100]), "p95-ns/request")
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "commits/s")
}

type benchmarkGate struct {
	io.Reader
	entered chan<- struct{}
	release <-chan struct{}
	once    sync.Once
}

func (r *benchmarkGate) Read(p []byte) (int, error) {
	r.once.Do(func() { r.entered <- struct{}{}; <-r.release })
	return r.Reader.Read(p)
}

// BenchmarkSyncDelta compares what one sync costs the server with full
// snapshots (every sync before delta chains) and with delta records
// (docs/sync-deltas.md). Sizes follow the Rust `sync` suite's fixture: the
// encrypted 1,000- and 10,000-item vaults and one- and 100-item deltas.
func BenchmarkSyncDelta(b *testing.B) {
	snapshots := map[string]int{"1k": 560 << 10, "10k": 5600 << 10}
	deltas := map[string]int{"one-item": 1 << 10, "100-items": 60 << 10}
	for _, vault := range []string{"1k", "10k"} {
		size := snapshots[vault]
		b.Run("vault-"+vault+"/upload-full", func(b *testing.B) { benchmarkUpload(b, size, 0) })
		for _, change := range []string{"one-item", "100-items"} {
			b.Run("vault-"+vault+"/upload-delta-"+change, func(b *testing.B) { benchmarkUpload(b, size, deltas[change]) })
			b.Run("vault-"+vault+"/download-delta-"+change, func(b *testing.B) { benchmarkDownload(b, size, deltas[change]) })
		}
		b.Run("vault-"+vault+"/download-full", func(b *testing.B) { benchmarkDownload(b, size, 0) })
		b.Run("vault-"+vault+"/no-change", func(b *testing.B) { benchmarkDownload(b, size, -1) })
	}
}

// benchmarkUpload commits full snapshots (delta == 0) or deltas onto a
// snapshot of size bytes. Chains restart outside the timer, as a client's
// compaction would.
func benchmarkUpload(b *testing.B, size, delta int) {
	s, _, token := fixture(b)
	id := randomID()
	snapshot := bytes.Repeat([]byte("s"), size)
	head := etag(localPut(s, token, id, "*", string(snapshot)))
	body := string(bytes.Repeat([]byte("d"), max(delta, 1)))
	seq := 0
	latencies := make([]int64, 0, b.N)
	b.ReportAllocs()
	b.SetBytes(int64(max(delta, size)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Restart the chain where a client would compact instead.
		if delta > 0 && (seq == 32 || (seq+1)*delta > size/2) {
			b.StopTimer()
			head = etag(localPut(s, token, id, head, string(snapshot)))
			seq = 0
			b.StartTimer()
		}
		start := time.Now()
		var w *httptest.ResponseRecorder
		if delta == 0 {
			w = localPut(s, token, id, head, string(snapshot))
		} else {
			w = deltaPut(s, token, id, head, body)
			seq++
		}
		latencies = append(latencies, time.Since(start).Nanoseconds())
		if w.Code != 200 {
			b.Fatal(w.Code, w.Body)
		}
		head = etag(w)
	}
	b.StopTimer()
	reportLatency(b, latencies)
}

// benchmarkDownload reads the full chain (delta == 0), the one record after
// the reader's version (delta > 0), or nothing new (delta < 0, a 304).
func benchmarkDownload(b *testing.B, size, delta int) {
	s, _, token := fixture(b)
	id := randomID()
	head := etag(localPut(s, token, id, "*", string(bytes.Repeat([]byte("s"), size))))
	since := head
	if delta > 0 {
		head = etag(deltaPut(s, token, id, head, string(bytes.Repeat([]byte("d"), delta))))
	}
	switch {
	case delta == 0:
		since = ""
	case delta < 0:
		since = head
	}
	latencies := make([]int64, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		w := chainGet(s, token, id, since)
		latencies = append(latencies, time.Since(start).Nanoseconds())
		if (delta < 0 && w.Code != 304) || (delta >= 0 && w.Code != 200) {
			b.Fatal(w.Code)
		}
		if i == 0 {
			b.SetBytes(int64(w.Body.Len()))
		}
	}
	b.StopTimer()
	reportLatency(b, latencies)
}

func reportLatency(b *testing.B, latencies []int64) {
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	if len(latencies) > 0 {
		b.ReportMetric(float64(latencies[(len(latencies)-1)/2]), "p50-ns/request")
		b.ReportMetric(float64(latencies[(len(latencies)-1)*95/100]), "p95-ns/request")
	}
}
