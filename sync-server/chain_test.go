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
	"testing"
	"time"
)

type chainPart struct {
	kind    byte
	version string
	body    string
}

// deltaRecord is a client delta record: the cleartext header the server
// parses, then an opaque sealed body.
func deltaRecord(id string, seq uint32, anchor, prev string, blobs []string, body string) []byte {
	header := append([]byte(nil), deltaMagic...)
	header = append(header, deltaFormat, 0, 0, 0)
	raw, _ := hex.DecodeString(id)
	header = append(header, raw...)
	header = binary.BigEndian.AppendUint32(header, seq)
	for _, version := range []string{anchor, prev} {
		raw, _ := hex.DecodeString(unquote(version))
		header = append(header, append(raw, make([]byte, 32-len(raw))...)...)
	}
	header = binary.BigEndian.AppendUint16(header, uint16(len(blobs)))
	for _, blob := range blobs {
		raw, _ := hex.DecodeString(blob)
		header = append(header, raw...)
	}
	header = append(header, make([]byte, 24)...) // A nonce.
	header = append(header, body...)
	return append(header, make([]byte, 16)...) // A tag.
}

// deltaBody extracts the opaque body of a delta record built by deltaRecord.
func deltaBody(record string) string {
	if len(record) < deltaFixed+40 || !strings.HasPrefix(record, "PMSD") {
		return "<not a delta>"
	}
	blobs := int(binary.BigEndian.Uint16([]byte(record[92:94])))
	return record[deltaFixed+32*blobs+24 : len(record)-16]
}

// deltaPut appends a delta with body after base, continuing the vault's
// current chain (a stale base names a predecessor that is no longer head).
func deltaPut(s *server, token, id, base, body string, blobs ...string) *httptest.ResponseRecorder {
	var seq uint32 = 1
	var anchor string
	if state := s.state(id); state != nil {
		seq, anchor = state.head().seq+1, state.anchor().Version
	}
	prev := ""
	if base != "*" {
		prev = base
	}
	r := httptest.NewRequest("PUT", "/v1/vaults/"+id+"/delta", bytes.NewReader(deltaRecord(id, seq, anchor, prev, blobs, body)))
	requestHeaders(r, token, base)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func chainGet(s *server, token, id, since string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	if since != "" {
		r.Header.Set("If-None-Match", since)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// parseChain splits a chain download; delta bodies are unwrapped.
func parseChain(t *testing.T, w *httptest.ResponseRecorder) []chainPart {
	t.Helper()
	if w.Code != 200 || w.Header().Get(formatHeader) != syncFeature {
		t.Fatalf("chain response %d %q: %s", w.Code, w.Header().Get(formatHeader), w.Body)
	}
	body := w.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("PMC2")) {
		t.Fatalf("chain magic: %q", body)
	}
	body = body[4:]
	var parts []chainPart
	for len(body) > 0 {
		if len(body) < 41 {
			t.Fatalf("truncated chain")
		}
		n := binary.BigEndian.Uint64(body[33:41])
		record := body[41 : 41+n]
		if versionOf(record) != hex.EncodeToString(body[1:33]) {
			t.Fatalf("record does not match its version")
		}
		part := chainPart{body[0], hex.EncodeToString(body[1:33]), string(record)}
		if part.kind == 2 {
			part.body = deltaBody(part.body)
		}
		parts = append(parts, part)
		body = body[41+n:]
	}
	return parts
}

func etag(w *httptest.ResponseRecorder) string { return w.Header().Get("ETag") }
func unquote(tag string) string                { return strings.Trim(tag, `"`) }

// A chain grows by compare-and-swap; a client gets exactly the records after
// the version it has, or the anchor and every delta when that version is not
// in the current chain.
func TestDeltaChainCommitsAndServesOnlyMissingRecords(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("d", 32)
	anchor := localPut(s, token, id, "*", strings.Repeat("s", 2000))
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
	for _, since := range []string{"", `"` + strings.Repeat("0", 64) + `"`} {
		parts = parseChain(t, chainGet(s, token, id, since))
		if len(parts) != 4 || parts[0].kind != 1 || parts[0].body != strings.Repeat("s", 2000) ||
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
	checkStorage(t, s)
}

// HEAD reports the current version and its anchor's size; downloads must ask
// for the chain format.
func TestHeadReportsTheAnchorAndDownloadsRequireChains(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("c", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 500)))
	head := etag(deltaPut(s, token, id, base, "delta"))
	r := httptest.NewRequest("HEAD", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || etag(w) != head || w.Header().Get("Content-Length") != "500" {
		t.Fatalf("HEAD: %d %s %s", w.Code, etag(w), w.Header().Get("Content-Length"))
	}
	// Listing agrees with HEAD: the head version and the anchor's size.
	r = httptest.NewRequest("GET", "/v1/vaults", nil)
	requestHeaders(r, token, "")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if want := `[{"id":"` + id + `","version":"` + unquote(head) + `","size":500}]` + "\n"; w.Code != 200 || w.Body.String() != want {
		t.Fatalf("list: %d %s, want %s", w.Code, w.Body, want)
	}
	r = httptest.NewRequest("GET", "/v1/vaults/"+id, nil)
	requestHeaders(r, token, "")
	r.Header.Del(syncAccept)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 400 || strings.Contains(w.Body.String(), "delta\n") {
		t.Fatalf("GET without the chain format: %d %q", w.Code, w.Body)
	}
	r = httptest.NewRequest("GET", "/v1/health", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"features":"sync-v2"`) {
		t.Fatalf("health: %s", w.Body)
	}
	checkStorage(t, s)
}

func TestDeltaLimitsRequireSnapshots(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("e", 32)
	head := etag(localPut(s, token, id, "*", strings.Repeat("s", 150*maxChain)))
	if w := deltaPut(s, token, id, head, strings.Repeat("x", 150*maxChain)); w.Code != 409 {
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
}

// Retention keeps --keep snapshots; a snapshot supersedes every earlier
// chain's deltas.
func TestSnapshotsStartNewChainsAndPruneTheDeltasTheySupersede(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("a", 32)
	dir := filepath.Join(s.root, "vaults", id)
	head := etag(localPut(s, token, id, "*", strings.Repeat("0", 2000)))
	countDeltas := func() int {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.delta"))
		return len(matches)
	}
	for round := 0; round < 5; round++ {
		for i := 0; i < 2; i++ {
			head = etag(deltaPut(s, token, id, head, "delta"))
		}
		head = etag(localPut(s, token, id, head, strings.Repeat("1", 2000+round)))
		time.Sleep(10 * time.Millisecond) // Distinct modification times order history.
	}
	// Three snapshots are kept, and no superseded delta.
	if snapshots, _ := filepath.Glob(filepath.Join(dir, "*.vault")); len(snapshots) != 3 || countDeltas() != 0 {
		t.Fatalf("retained %d snapshots %d deltas", len(snapshots), countDeltas())
	}
	for i := 0; i < 2; i++ {
		head = etag(deltaPut(s, token, id, head, "current"))
	}
	if countDeltas() != 2 {
		t.Fatalf("current chain: %d deltas", countDeltas())
	}
	checkStorage(t, s)
}

func TestTamperedOrBrokenDeltaChainsAreNeverServed(t *testing.T) {
	for _, attack := range []string{"header", "body", "truncate", "drop", "relink", "foreign", "retarget", "head"} {
		t.Run(attack, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("b", 32)
			dir := filepath.Join(s.root, "vaults", id)
			base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
			first := unquote(etag(deltaPut(s, token, id, base, "first")))
			head := unquote(etag(deltaPut(s, token, id, `"`+first+`"`, "second")))
			path := filepath.Join(dir, first+".delta")
			// install makes record the head under its own (valid) name.
			install := func(record []byte) {
				name := versionOf(record) + ".delta"
				os.WriteFile(filepath.Join(dir, name), record, 0600)
				os.WriteFile(filepath.Join(dir, "head"), headBytes(name, s.state(id).writeKey), 0600)
			}
			switch attack {
			case "header":
				data, _ := os.ReadFile(path)
				data[30] ^= 1 // The anchor version.
				os.WriteFile(path, data, 0600)
			case "body":
				data, _ := os.ReadFile(path)
				data[len(data)-1] ^= 1
				os.WriteFile(path, data, 0600)
			case "truncate":
				os.Truncate(path, deltaFixed+2)
			case "drop":
				os.Remove(path)
			case "relink":
				// A record under its true name whose predecessor is another
				// vault's snapshot.
				other := etag(localPut(s, token, strings.Repeat("9", 32), "*", strings.Repeat("o", 2000)))
				install(deltaRecord(id, 2, base, other, nil, "relinked"))
			case "foreign":
				install(deltaRecord(strings.Repeat("9", 32), 2, base, first, nil, "foreign"))
			case "retarget":
				os.WriteFile(filepath.Join(dir, "head"), headBytes(strings.Repeat("0", 64)+".delta", s.state(id).writeKey), 0600)
			case "head":
				os.WriteFile(filepath.Join(dir, "head"), []byte("pm-sync head v2\n"+head+".delta\n"), 0600)
			}
			// A missing or truncated record is caught when it is opened;
			// every record is rehashed and every link verified when the
			// server starts.
			if attack == "truncate" || attack == "drop" {
				if w := chainGet(s, token, id, ""); w.Code != 500 || strings.Contains(w.Body.String(), "second") {
					t.Fatalf("served a broken chain: %d", w.Code)
				}
			}
			w := chainGet(restart(t, s), token, id, "")
			if w.Code != 500 || strings.Contains(w.Body.String(), "second") {
				t.Fatalf("served a broken chain after a restart: %d", w.Code)
			}
		})
	}
}

// The server checks the links a delta's authenticated header names: its
// vault, its position, its anchor and its predecessor.
func TestDeltasMustContinueTheCurrentChain(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("8", 32)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	put := func(record []byte, ifMatch string) int {
		r := httptest.NewRequest("PUT", "/v1/vaults/"+id+"/delta", bytes.NewReader(record))
		requestHeaders(r, token, ifMatch)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	other := strings.Repeat("1", 64)
	for name, c := range map[string]struct {
		record []byte
		code   int
	}{
		"another vault":       {deltaRecord(strings.Repeat("9", 32), 1, base, base, nil, "x"), 400},
		"wrong position":      {deltaRecord(id, 2, base, base, nil, "x"), 400},
		"wrong anchor":        {deltaRecord(id, 1, other, base, nil, "x"), 400},
		"stale predecessor":   {deltaRecord(id, 1, base, other, nil, "x"), 412},
		"not a delta":         {[]byte(strings.Repeat("z", 200)), 400},
		"too many blobs":      {deltaRecord(id, 1, base, base, make([]string, maxDeltaBlobs+1), "x"), 400},
		"duplicate blobs":     {deltaRecord(id, 1, base, base, []string{other, other}, "x"), 400},
		"truncated blob list": {deltaRecord(id, 1, base, base, nil, "x")[:deltaFixed+10], 400},
	} {
		if code := put(c.record, base); code != c.code {
			t.Errorf("%s: %d, want %d", name, code, c.code)
		}
	}
	if code := put(deltaRecord(id, 1, base, base, nil, "x"), base); code != 200 {
		t.Fatalf("valid delta: %d", code)
	}
	checkStorage(t, s)
}

// Every barrier of a delta commit: a failure before the head is published
// leaves the previous acknowledgement current, also after a restart.
func TestDeltaCommitFaultsPreserveLastAcknowledgement(t *testing.T) {
	for _, phase := range []string{"sync-enospc", "sync-eio", "record-sync", "head-sync", "delta-rename", "head-rename", "directory-sync"} {
		t.Run(phase, func(t *testing.T) {
			s, _, token := fixture(t)
			id := strings.Repeat("3", 32)
			base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
			acked := etag(deltaPut(s, token, id, base, "acknowledged"))
			restore := injectCommitFault(t, phase)
			w := deltaPut(s, token, id, acked, "unacknowledged")
			if w.Code != 500 {
				t.Fatalf("failure returned %d", w.Code)
			}
			restore()
			if err := startupCleanup(s.root); err != nil {
				t.Fatal(err)
			}
			checkStorage(t, s)
			restarted := restart(t, s)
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
		case 412, 429: // Losers, and racers past this device's transfer limit.
		default:
			t.Fatalf("racer: %d", code)
		}
	}
	if committed != 1 {
		t.Fatalf("%d writers committed one base", committed)
	}
	checkStorage(t, s)
}

func TestStartupRemovesDeltasWithoutAnchors(t *testing.T) {
	s, _, token := fixture(t)
	id := strings.Repeat("7", 32)
	dir := filepath.Join(s.root, "vaults", id)
	base := etag(localPut(s, token, id, "*", strings.Repeat("s", 2000)))
	orphan := unquote(etag(deltaPut(s, token, id, base, "delta")))
	record, err := os.ReadFile(filepath.Join(dir, orphan+".delta"))
	if err != nil {
		t.Fatal(err)
	}
	head := etag(localPut(s, token, id, `"`+orphan+`"`, "full"))
	// Simulate a crash after an anchor was pruned but before its deltas were.
	os.Remove(filepath.Join(dir, unquote(base)+".vault"))
	if err := os.WriteFile(filepath.Join(dir, orphan+".delta"), record, 0600); err != nil {
		t.Fatal(err)
	}
	if err := startupCleanup(s.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, orphan+".delta")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan delta kept")
	}
	if w := chainGet(s, token, id, ""); w.Code != 200 || etag(w) != head {
		t.Fatal(w.Code)
	}
}

// The index answers every request from memory and always equals what a
// restart reads back from disk: snapshots, deltas, a new chain, pruning,
// and several vaults.
func TestIndexMatchesDiskAfterEveryCommitAndRestart(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.keep = 2
	ids := []string{strings.Repeat("1", 32), strings.Repeat("2", 32)}
	heads := map[string]string{}
	for round := 0; round < 3; round++ {
		for _, id := range ids {
			base := heads[id]
			if base == "" {
				base = "*"
			}
			heads[id] = etag(localPut(s, token, id, base, strings.Repeat("s", 2000+round)))
			checkIndex(t, s)
			for i := 0; i < 3; i++ {
				heads[id] = etag(deltaPut(s, token, id, heads[id], "delta"))
				checkIndex(t, s)
			}
		}
	}
	restarted := restart(t, s)
	for _, id := range ids {
		state := restarted.state(id)
		if state == nil || `"`+state.head().Version+`"` != heads[id] || len(state.records) != 4 {
			t.Fatalf("restart: %+v", state)
		}
		if parts := parseChain(t, chainGet(restarted, token, id, "")); len(parts) != 4 {
			t.Fatalf("chain after restart: %d records", len(parts))
		}
	}
}
