package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Complements the durable transfer benchmarks with small authenticated reads.
// Fixture creation is outside the timer; the actual middleware and filesystem
// authorization/head reads stay inside it, exactly as on the wire.
func BenchmarkHotHandlers(b *testing.B) {
	s, _, token := fixture(b)
	id := strings.Repeat("e", 32)
	head := etag(localPut(s, token, id, "*", "synthetic ciphertext"))
	for _, name := range []string{"authorize", "health", "events", "head", "conditional-chain"} {
		b.Run(name, func(b *testing.B) {
			path := "/v1/vaults/" + id
			method := "GET"
			if name == "health" {
				path = "/v1/health"
			} else if name == "events" {
				path = "/v1/events"
			} else if name == "head" {
				method = "HEAD"
			}
			r := httptest.NewRequest(method, path, nil)
			requestHeaders(r, token, "")
			if name == "conditional-chain" {
				r.Header.Set(chainAccept, chainFeature)
				r.Header.Set("If-None-Match", head)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if name == "authorize" {
					if s.authorized(r) == "" {
						b.Fatal("authorization failed")
					}
					continue
				}
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				want := 200
				if name == "conditional-chain" {
					want = 304
				}
				if w.Code != want {
					b.Fatal(w.Code)
				}
			}
		})
	}
}
