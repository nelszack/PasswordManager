package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type chainPart struct {
	kind    byte
	version string
	body    string
}

func deltaPut(s *server, token, id, base, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id+"/delta", strings.NewReader(body))
	requestHeaders(r, token, base)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func chainGet(s *server, token, id, since string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	r.Header.Set(chainAccept, chainFeature)
	if since != "" {
		r.Header.Set("If-None-Match", since)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func parseChain(t *testing.T, w *httptest.ResponseRecorder) []chainPart {
	t.Helper()
	if w.Code != 200 || w.Header().Get(formatHeader) != chainFeature {
		t.Fatalf("chain response %d %q: %s", w.Code, w.Header().Get(formatHeader), w.Body)
	}
	body := w.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("PMC1")) {
		t.Fatalf("chain magic: %q", body)
	}
	body = body[4:]
	var parts []chainPart
	for len(body) > 0 {
		if len(body) < 25 {
			t.Fatalf("truncated chain")
		}
		n := binary.BigEndian.Uint64(body[17:25])
		parts = append(parts, chainPart{body[0], hex.EncodeToString(body[1:17]), string(body[25 : 25+n])})
		body = body[25+n:]
	}
	return parts
}

func etag(w *httptest.ResponseRecorder) string { return w.Header().Get("ETag") }
func unquote(tag string) string                  { return strings.Trim(tag, `"`) }

// A chain grows by compare-and-swap; a client gets exactly the records after
// the version it has, or the anchor and every delta when that version is not
// in the current chain.
func TestDeltaChainCommitsAndServesOnlyMissingRecords(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	anchor := localPut(s, token, id, "*", strings.Repeat("s", 100))
	if deltaPut(s, token, id, "*", "first").Code != 412 {
		t.Fatal("a delta needs an existing base")
	}
	versions := []string{etag(anchor)}
	for _, body := range []string{"one", "two", "three"} {
		w := deltaPut(s, token, id, versions[len(versions)-1], body)
		if w.Code != 200 {
			t.Fatalf("delta: %d %s", w.Code, w.Body)
		}
		versions = append(versions, etag(w))
	}
	if w := deltaPut(s, token, id, versions[1], "stale"); w.Code != 412 {
		t.Fatalf("stale delta: %d", w.Code)
	}
	if w := chainGet(s, token, id, versions[3]); w.Code != 304 || etag(w) != versions[3] {
		t.Fatalf("current: %d", w.Code)
	}
	parts := parseChain(t, chainGet(s, token, id, versions[1]))
	if len(parts) != 2 || parts[0].body != "two" || parts[1].body != "three" || parts[0].kind != 2 ||
		parts[1].version != unquote(versions[3]) {
		t.Fatalf("after first delta: %+v", parts)
	}
	parts = parseChain(t, chainGet(s, token, id, versions[0]))
	if len(parts) != 3 || parts[0].body != "one" {
		t.Fatalf("after anchor: %+v", parts)
	}
	for _, since := range []string{"", `"` + strings.Repeat("0", 32) + `"`} {
		parts = parseChain(t, chainGet(s, token, id, since))
		if len(parts) != 4 || parts[0].kind != 1 || parts[0].body != strings.Repeat("s", 100) ||
			parts[0].version != unquote(versions[0]) || parts[3].body != "three" {
			t.Fatalf("full chain: %+v", parts)
		}
	}
	// A snapshot head is served as a one-record chain.
	full := localPut(s, token, id, versions[3], "compacted")
	if full.Code != 200 {
		t.Fatal(full.Code)
	}
	parts = parseChain(t, chainGet(s, token, id, versions[3]))
	if len(parts) != 1 || parts[0].kind != 1 || parts[0].body != "compacted" {
		t.Fatalf("new chain: %+v", parts)
	}
	checkAccounting(t, s)
}

// Older clients never receive a delta: while one is current they get 503 and
// new clients are asked for a full snapshot; their reads also stop new deltas.
func TestOlderClientsNeverReadDeltasAndSteerTowardSnapshots(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("c", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 50)))
	head := etag(deltaPut(s, token, id, base, "delta"))
	if w := chainGet(s, token, id, head); w.Code != 304 || w.Header().Get(wantedHeader) != "" {
		t.Fatalf("before an older reader: %d %q", w.Code, w.Header().Get(wantedHeader))
	}
	r := httptest.NewRequest("HEAD", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || etag(w) != head || w.Header().Get("Content-Length") != "50" {
		t.Fatalf("legacy HEAD: %d %s %s", w.Code, etag(w), w.Header().Get("Content-Length"))
	}
	if legacyReaderActive(filepath.Join(s.root, "vaults", id)) {
		t.Fatal("HEAD must not mark an older reader")
	}
	w = localGet(s, token, id)
	if w.Code != 503 || strings.Contains(w.Body.String(), "delta\n") || w.Header().Get("Retry-After") == "" {
		t.Fatalf("legacy GET of a delta: %d %q", w.Code, w.Body)
	}
	if w := chainGet(s, token, id, head); w.Code != 304 || w.Header().Get(wantedHeader) != "wanted" {
		t.Fatalf("snapshot wanted: %d", w.Code)
	}
	if w := deltaPut(s, token, id, head, "more"); w.Code != 409 {
		t.Fatalf("delta while an older client reads: %d", w.Code)
	}
	// An older client may still replace the head with a full snapshot.
	next := localPut(s, token, id, head, "legacy-full")
	if next.Code != 200 {
		t.Fatal(next.Code)
	}
	if w := localGet(s, token, id); w.Code != 200 || w.Body.String() != "legacy-full" {
		t.Fatalf("legacy read of snapshot: %d", w.Code)
	}
	if w := deltaPut(s, token, id, etag(next), "more"); w.Code != 409 {
		t.Fatalf("deltas stay refused within the window: %d", w.Code)
	}
	old := time.Now().Add(-legacyWindow - time.Hour)
	if err := os.Chtimes(filepath.Join(s.root, "vaults", id, legacyMarker), old, old); err != nil {
		t.Fatal(err)
	}
	if w := deltaPut(s, token, id, etag(next), "more"); w.Code != 200 {
		t.Fatalf("deltas resume after the window: %d", w.Code)
	}
	// The health endpoint and every response advertise the capability.
	r = httptest.NewRequest("GET", "/v1/health", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"features":"chain-v1"`) || w.Header().Get(featuresHeader) != chainFeature {
		t.Fatalf("health: %s", w.Body)
	}
	checkAccounting(t, s)
}

func TestDeltaLimitsRequireSnapshots(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("e", 32)
	head := etag(localPut(s, token, id, "*", strings.Repeat("s", 1000)))
	if w := deltaPut(s, token, id, head, strings.Repeat("x", 1001)); w.Code != 409 {
		t.Fatalf("delta larger than its anchor: %d", w.Code)
	}
	for i := 0; i < maxChain; i++ {
		w := deltaPut(s, token, id, head, "x")
		if w.Code != 200 {
			t.Fatalf("delta %d: %d %s", i, w.Code, w.Body)
		}
		head = etag(w)
	}
	if w := deltaPut(s, token, id, head, "x"); w.Code != 409 {
		t.Fatalf("delta past the chain limit: %d", w.Code)
	}
	if parts := parseChain(t, chainGet(s, token, id, "")); len(parts) != maxChain+1 {
		t.Fatalf("full chain: %d records", len(parts))
	}
	// A legacy (pre-v2) snapshot head needs a full snapshot first.
	legacy := strings.Repeat("f", 32)
	dir := filepath.Join(s.root, "vaults", legacy)
	version := strings.Repeat("1", 32)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, version+".vault"), []byte("bare"), 0600)
	os.WriteFile(filepath.Join(dir, "head.json"), []byte(`{"version":"`+version+`","size":4}`), 0600)
	if w := deltaPut(s, token, legacy, `"`+version+`"`, "x"); w.Code != 409 {
		t.Fatalf("delta onto a legacy head: %d", w.Code)
	}
}

// Retention keeps --keep snapshots; deltas leave with their anchor.
func TestSnapshotsStartNewChainsAndPruneDeltasWithTheirAnchor(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("a", 32)
	dir := filepath.Join(s.root, "vaults", id)
	head := etag(localPut(s, token, id, "*", strings.Repeat("0", 64)))
	countDeltas := func() int {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.delta"))
		return len(matches)
	}
	for round := 0; round < 5; round++ {
		for i := 0; i < 2; i++ {
			head = etag(deltaPut(s, token, id, head, "delta"))
		}
		head = etag(localPut(s, token, id, head, strings.Repeat("1", 64)))
		time.Sleep(10 * time.Millisecond) // Distinct modification times order history.
	}
	// Three snapshots are kept; only the two older anchors still have deltas.
	if snapshots, _ := filepath.Glob(filepath.Join(dir, "*.vault")); len(snapshots) != 3 || countDeltas() != 4 {
		t.Fatalf("retained %d snapshots %d deltas", len(snapshots), countDeltas())
	}
	checkAccounting(t, s)
}

func TestTamperedOrBrokenDeltaChainsAreNeverServed(t *testing.T) {
	for _, attack := range []string{"header", "truncate", "drop", "relink", "retarget"} {
		t.Run(attack, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("b", 32)
			dir := filepath.Join(s.root, "vaults", id)
			base := etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
			first := unquote(etag(deltaPut(s, token, id, base, "first")))
			head := unquote(etag(deltaPut(s, token, id, `"`+first+`"`, "second")))
			path := filepath.Join(dir, first+".delta")
			switch attack {
			case "header":
				data, _ := os.ReadFile(path)
				data[60] ^= 1 // The cumulative size.
				os.WriteFile(path, data, 0600)
			case "truncate":
				os.Truncate(path, deltaHeaderSize+2)
			case "drop":
				os.Remove(path)
			case "relink":
				// A valid record whose predecessor is not the previous record.
				other := unquote(etag(localPut(s, token, strings.Repeat("9", 32), "*", strings.Repeat("o", 100))))
				data, _ := os.ReadFile(filepath.Join(dir, head+".delta"))
				h := deltaHeader(head, other, unquote(base), 2, 10, int64(len(data)-deltaHeaderSize))
				os.WriteFile(filepath.Join(dir, head+".delta"), append(h, data[deltaHeaderSize:]...), 0600)
			case "retarget":
				os.Remove(filepath.Join(dir, "head.json"))
				os.Symlink("../"+strings.Repeat("0", 32)+".delta", filepath.Join(dir, "head.json"))
			}
			w := chainGet(s, token, id, "")
			if w.Code != 500 || strings.Contains(w.Body.String(), "second") {
				t.Fatalf("served a broken chain: %d", w.Code)
			}
		})
	}
}

// Every barrier of a delta commit: a failure before the head is published
// leaves the previous acknowledgement current, also after a restart.
func TestDeltaCommitFaultsPreserveLastAcknowledgement(t *testing.T) {
	for _, phase := range []string{"sync-enospc", "sync-eio", "delta-rename", "head-rename", "directory-sync"} {
		t.Run(phase, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("3", 32)
			base := etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
			acked := etag(deltaPut(s, token, id, base, "acknowledged"))
			flush, rename, dirSync := syncFile, renameSnapshot, syncDirectory
			t.Cleanup(func() { syncFile, renameSnapshot, syncDirectory = flush, rename, dirSync })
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
			default:
				renameSnapshot = func(from, to string) error {
					if (phase == "head-rename") == strings.HasSuffix(to, "head.json") {
						return syscall.ENOSPC
					}
					return rename(from, to)
				}
			}
			w := deltaPut(s, token, id, acked, "unacknowledged")
			if w.Code != 500 {
				t.Fatalf("failure returned %d", w.Code)
			}
			syncFile, renameSnapshot, syncDirectory = flush, rename, dirSync
			if err := removeAbandoned(s.root); err != nil {
				t.Fatal(err)
			}
			checkAccounting(t, s)
			restarted, err := newServer(s.root, s.budget, s.keep)
			if err != nil {
				t.Fatal(err)
			}
			got := chainGet(restarted, token, id, base)
			if phase == "directory-sync" {
				// Visible but not confirmed durable: the client was told the
				// outcome is uncertain and rechecks; the chain stays valid.
				parts := parseChain(t, got)
				if len(parts) != 2 || parts[1].body != "unacknowledged" {
					t.Fatalf("uncertain commit: %+v", parts)
				}
				return
			}
			parts := parseChain(t, got)
			if len(parts) != 1 || parts[0].body != "acknowledged" || etag(got) != acked {
				t.Fatalf("lost last ack: %+v", parts)
			}
			// The chain continues normally after the failure.
			if w := deltaPut(restarted, token, id, acked, "next"); w.Code != 200 {
				t.Fatalf("after fault: %d", w.Code)
			}
		})
	}
}

func TestOnlyOneDeltaWriterCommitsTheSameBase(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("4", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 1000)))
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		go func() { results <- deltaPut(s, token, id, base, "racer").Code }()
	}
	committed := 0
	for i := 0; i < 8; i++ {
		switch code := <-results; code {
		case 200:
			committed++
		case 412, 503:
		default:
			t.Fatalf("racer: %d", code)
		}
	}
	if committed != 1 {
		t.Fatalf("%d writers committed one base", committed)
	}
	checkAccounting(t, s)
}

// Older server binaries refuse delta heads; offline rollback refuses them too
// (only a client can produce a snapshot) and removes unreachable deltas.
func TestOlderBinariesAndRollbackNeverMisreadDeltas(t *testing.T) {
	s, _, token := fixture(t)
	withDelta, compacted := strings.Repeat("5", 32), strings.Repeat("6", 32)
	base := etag(localPut(s, token, withDelta, "*", strings.Repeat("s", 100)))
	head := etag(deltaPut(s, token, withDelta, base, "delta"))
	if _, _, err := legacyRead(filepath.Join(s.root, "vaults", withDelta)); err == nil {
		t.Fatal("an older binary read a delta head")
	}
	other := etag(localPut(s, token, compacted, "*", strings.Repeat("s", 100)))
	other = etag(deltaPut(s, token, compacted, other, "delta"))
	other = etag(localPut(s, token, compacted, other, "snapshot"))
	err := s.rollbackStorage()
	if err == nil || !strings.Contains(err.Error(), withDelta) || strings.Contains(err.Error(), compacted) {
		t.Fatalf("rollback: %v", err)
	}
	if deltas, _ := filepath.Glob(filepath.Join(s.root, "vaults", compacted, "*.delta")); len(deltas) != 0 {
		t.Fatalf("unreachable deltas kept: %v", deltas)
	}
	if h, data, err := legacyRead(filepath.Join(s.root, "vaults", compacted)); err != nil ||
		string(data) != "snapshot" || `"`+h.Version+`"` != other {
		t.Fatalf("converted vault: %v", err)
	}
	// The delta vault now asks clients for a snapshot; once one arrives the
	// rollback completes.
	if w := chainGet(s, token, withDelta, head); w.Header().Get(wantedHeader) != "wanted" {
		t.Fatal("rollback did not request a snapshot")
	}
	if localPut(s, token, withDelta, head, "full").Code != 200 {
		t.Fatal("snapshot upload")
	}
	if err := s.rollbackStorage(); err != nil {
		t.Fatal(err)
	}
	if _, data, err := legacyRead(filepath.Join(s.root, "vaults", withDelta)); err != nil || string(data) != "full" {
		t.Fatalf("after snapshot: %v", err)
	}
}

func TestStartupRemovesDeltasWithoutAnchors(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("7", 32)
	dir := filepath.Join(s.root, "vaults", id)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 100)))
	orphan := unquote(etag(deltaPut(s, token, id, base, "delta")))
	head := etag(localPut(s, token, id, `"`+orphan+`"`, "full"))
	// Simulate a crash after an anchor was pruned but before its deltas were.
	os.Remove(filepath.Join(dir, unquote(base)+".vault"))
	if _, err := os.Stat(filepath.Join(dir, orphan+".delta")); err != nil {
		t.Fatal(err)
	}
	if err := removeAbandoned(s.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, orphan+".delta")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan delta kept")
	}
	if w := chainGet(s, token, id, ""); w.Code != 200 || etag(w) != head {
		t.Fatal(w.Code)
	}
}
