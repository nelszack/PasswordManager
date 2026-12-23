package main

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// loseHead removes a vault's head file, as damage would.
func loseHead(t *testing.T, s *server, id string) {
	t.Helper()
	if err := os.Remove(filepath.Join(s.root, "vaults", id, "head")); err != nil {
		t.Fatal(err)
	}
}

// listed returns the IDs GET /v1/vaults lists.
func listed(t *testing.T, s *server, token string) []string {
	t.Helper()
	r := httptest.NewRequest("GET", "/v1/vaults", nil)
	requestHeaders(r, token, "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("listing: %d %s", w.Code, w.Body)
	}
	var vaults []vaultInfo
	if err := json.Unmarshal(w.Body.Bytes(), &vaults); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range vaults {
		ids = append(ids, v.ID)
	}
	return ids
}

// An acknowledged vault whose head is lost keeps every file through a
// restart. It is absent (404, not listed) until a device with a creation
// permit uploads it again; that upload continues the directory, its old
// snapshots count as history for --keep, and its staging files go.
func TestAHeadlessVaultKeepsItsFilesUntilAFirstUploadContinuesIt(t *testing.T) {
	s, _, owner := fixture(t)
	s.openCreation = false
	s.limits.keep = 2
	device := deviceID(owner)
	id := strings.Repeat("a", 32)
	dir := filepath.Join(s.root, "vaults", id)
	if err := grantPermit(s.root, device, id, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	first := localPut(s, owner, id, "*", "one")
	if first.Code != 200 {
		t.Fatalf("create: %d %s", first.Code, first.Body)
	}
	time.Sleep(10 * time.Millisecond) // Distinct modification times order history.
	second := localPut(s, owner, id, etag(first), "two")
	if second.Code != 200 {
		t.Fatalf("second: %d", second.Code)
	}
	loseHead(t, s, id)
	if err := os.WriteFile(filepath.Join(dir, ".pending-stale"), []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	// Stopped while a creation had claimed a permit: the restart releases it.
	if err := grantPermit(s.root, device, id, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.claimPermit(device, id); err != nil {
		t.Fatal(err)
	}
	want := dirState(t, dir)
	restarted := restart(t, s)
	restarted.openCreation = false
	if got := dirState(t, dir); !maps.Equal(got, want) {
		t.Fatalf("startup changed the headless vault:\nwant %v\ngot  %v", want, got)
	}
	if w := chainGet(restarted, owner, id, ""); w.Code != 404 {
		t.Fatalf("headless vault download: %d", w.Code)
	}
	if ids := listed(t, restarted, owner); slices.Contains(ids, id) {
		t.Fatalf("headless vault listed: %v", ids)
	}
	if p, err := readPermit(s.root, device); err != nil || p.Claimed != "" {
		t.Fatalf("claimed permit not released: %+v %v", p, err)
	}
	other := addDevice(t, restarted)
	if w := localPut(restarted, other, id, "*", "hijack"); w.Code != 403 {
		t.Fatalf("first upload without a permit: %d", w.Code)
	}
	if got := dirState(t, dir); !maps.Equal(got, want) {
		t.Fatal("a refused upload changed the headless vault")
	}
	third := localPut(restarted, owner, id, "*", "three")
	if third.Code != 200 {
		t.Fatalf("first upload into the headless vault: %d %s", third.Code, third.Body)
	}
	if got, want := vaultFiles(t, restarted, id, "*.vault"), sorted(unquote(etag(second))+".vault", unquote(etag(third))+".vault"); !slices.Equal(got, want) {
		t.Fatalf("snapshots after the first upload: %v, want %v (keep 2)", got, want)
	}
	if got := vaultFiles(t, restarted, id, ".pending-*"); len(got) != 0 {
		t.Fatalf("staging files kept: %v", got)
	}
	if _, err := os.Stat(permitPath(s.root, device)); !os.IsNotExist(err) {
		t.Fatalf("permit not consumed: %v", err)
	}
	checkStorage(t, restarted)
	if w := chainGet(restart(t, restarted), owner, id, ""); w.Code != 200 || etag(w) != etag(third) {
		t.Fatalf("after another restart: %d", w.Code)
	}
}

// A headless vault counts against --max-vaults like any vault (also one a
// failed first commit leaves while serving) and its snapshots are never
// reclaimed for space.
func TestHeadlessVaultsCountTowardTheLimitAndAreNeverReclaimed(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.maxVaults = 3
	kept, lost, failed, extra := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	body := strings.Repeat("x", 1000)
	head := etag(localPut(s, token, kept, "*", body))
	time.Sleep(10 * time.Millisecond)
	head = etag(localPut(s, token, kept, head, body+"2")) // History to reclaim.
	if w := localPut(s, token, lost, "*", body+"lost"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	loseHead(t, s, lost)
	restarted := restart(t, s)
	// A first commit that fails after its snapshot is in place.
	restore := injectCommitFault(t, "head-rename")
	if w := localPut(restarted, token, failed, "*", body+"failed"); w.Code != 500 {
		t.Fatalf("failing first commit: %d", w.Code)
	}
	restore()
	if w := chainGet(restarted, token, failed, ""); w.Code != 404 {
		t.Fatalf("failed first commit served: %d", w.Code)
	}
	if w := localPut(restarted, token, extra, "*", body); w.Code != 507 {
		t.Fatalf("a vault past the limit (2 headless): %d %s", w.Code, w.Body)
	}
	lostDir := filepath.Join(s.root, "vaults", lost)
	want := dirState(t, lostDir)
	// An upload that only fits if more than the history is freed.
	simulateDisk(t, restarted, 1<<22)
	free, err := diskFree(restarted.root)
	if err != nil {
		t.Fatal(err)
	}
	restarted.limits.minFree = free - int64(len(body)+maxHeadBytes) + 4000
	if w := localPut(restarted, token, kept, head, body+"3"); w.Code != 507 {
		t.Fatalf("upload needing more than the history: %d %s", w.Code, w.Body)
	}
	if got := vaultFiles(t, restarted, kept, "*.vault"); len(got) != 1 {
		t.Fatalf("history not reclaimed: %v", got)
	}
	if got := dirState(t, lostDir); !maps.Equal(got, want) {
		t.Fatal("reclaim removed a headless vault's snapshots")
	}
	restarted.limits.minFree = 0
	// Continuing headless vaults needs no further room.
	for _, id := range []string{lost, failed} {
		if w := localPut(restarted, token, id, "*", body+"again"+id); w.Code != 200 {
			t.Fatalf("first upload into headless %s: %d %s", id, w.Code, w.Body)
		}
	}
	if w := localPut(restarted, token, extra, "*", body); w.Code != 507 {
		t.Fatalf("a vault past the limit: %d", w.Code)
	}
	checkStorage(t, restarted)
}

// Startup decides from one listing of each vault directory. A directory
// that cannot be listed keeps every file and counts against the vault
// limit; once it can be listed again it is the headless vault it was.
func TestAVaultDirectoryThatCannotBeListedStaysWholeAndCounted(t *testing.T) {
	s, _, token := fixture(t)
	s.limits.maxVaults = 1
	lost, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if w := localPut(s, token, lost, "*", "acknowledged"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	loseHead(t, s, lost)
	dir := filepath.Join(s.root, "vaults", lost)
	if err := os.WriteFile(filepath.Join(dir, ".pending-stale"), []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	want := dirState(t, dir)
	open, list := openFile, readDir
	failed := failReads(t, func(path string) bool { return path == dir }, "readdir")
	restarted := restart(t, s)
	openFile, readDir = open, list
	if failed() == 0 {
		t.Fatal("no listing failed")
	}
	if got := dirState(t, dir); !maps.Equal(got, want) {
		t.Fatalf("startup changed an unlisted vault:\nwant %v\ngot  %v", want, got)
	}
	if state := restarted.state(lost); state == nil || !strings.HasPrefix(state.err.Error(), "unreadable vault directory") {
		t.Fatalf("unlisted vault: %+v", state)
	}
	if w := localPut(restarted, token, other, "*", "another"); w.Code != 507 {
		t.Fatalf("a vault past the limit: %d %s", w.Code, w.Body)
	}
	again := restart(t, restarted)
	if w := localPut(again, token, other, "*", "another"); w.Code != 507 {
		t.Fatalf("a vault past the limit (headless): %d", w.Code)
	}
	if w := localPut(again, token, lost, "*", "again"); w.Code != 200 {
		t.Fatalf("first upload into the headless vault: %d %s", w.Code, w.Body)
	}
}

// A creation stopped after its snapshot, then a start that cannot list the
// vault: the claimed permit stays claimed, neither used nor released. The
// next clean start finds the vault headless and releases it, the first
// upload succeeds with it, and once used it never creates another vault.
func TestAPermitClaimedForAnUnreadableVaultWaitsForAStartThatCanTell(t *testing.T) {
	s, _, owner := fixture(t)
	s.openCreation = false
	device := deviceID(owner)
	id, another := strings.Repeat("a", 32), strings.Repeat("b", 32)
	dir := filepath.Join(s.root, "vaults", id)
	if err := grantPermit(s.root, device, "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.claimPermit(device, id); err != nil {
		t.Fatal(err)
	}
	// The stopped creation left its snapshot but no head.
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, strings.Repeat("c", 64)+".vault"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	claimed := func() string {
		t.Helper()
		p, err := readPermit(s.root, device)
		if err != nil {
			t.Fatalf("permit: %v", err)
		}
		return p.Claimed
	}
	open, list := openFile, readDir
	failReads(t, func(path string) bool { return path == dir }, "readdir")
	restart(t, s)
	openFile, readDir = open, list
	if got := claimed(); got != id {
		t.Fatalf("claim after a start that could not list the vault: %q", got)
	}
	clean := restart(t, s)
	clean.openCreation = false
	if got := claimed(); got != "" {
		t.Fatalf("claim after a clean start: %q", got)
	}
	if w := localPut(clean, owner, id, "*", "created"); w.Code != 200 {
		t.Fatalf("first upload: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(permitPath(s.root, device)); !os.IsNotExist(err) {
		t.Fatalf("permit not used: %v", err)
	}
	again := restart(t, clean)
	again.openCreation = false
	if w := localPut(again, owner, another, "*", "second"); w.Code != 403 {
		t.Fatalf("a used permit created another vault: %d", w.Code)
	}
}
