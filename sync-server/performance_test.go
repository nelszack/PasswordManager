package main

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"
)

// Version 2 adds realistic ciphertext sizes, production admission (16), CAS
// collisions, quota reclamation and individual request latency. Keep the legacy
// BenchmarkConcurrentSync unchanged so its older results remain comparable.
func BenchmarkUploadV2(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20, 8 << 20} {
		b.Run(fmt.Sprintf("bytes-%d", size), func(b *testing.B) {
			for _, mode := range []string{"single", "distinct-16", "same-vault-16", "quota"} {
				b.Run(mode, func(b *testing.B) { benchmarkUploadV2(b, size, mode) })
			}
		})
	}
}

func benchmarkUploadV2(b *testing.B, size int, mode string) {
	s, _, token := fixture(b)
	s.budget = 1 << 40
	payload := bytes.Repeat([]byte("x"), size)
	put := func(path, base string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", path, bytes.NewReader(payload))
		requestHeaders(r, token, base)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	path := "/v1/vaults/" + randomID()
	base := "*"
	if mode == "quota" {
		for i := 0; i < 3; i++ {
			w := put(path, base)
			if w.Code != 200 {
				b.Fatal(w.Code)
			}
			base = w.Header().Get("ETag")
		}
		s.budget = s.used + int64(size)/2 + maxHeadBytes
	}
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
	case "single", "quota":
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
					reader := &benchmarkGate{Reader: bytes.NewReader(payload), entered: entered, release: release}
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
	*bytes.Reader
	entered chan<- struct{}
	release <-chan struct{}
	once    sync.Once
}

func (r *benchmarkGate) Read(p []byte) (int, error) {
	r.once.Do(func() { r.entered <- struct{}{}; <-r.release })
	return r.Reader.Read(p)
}
