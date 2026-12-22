package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The vault index keeps every vault's committed chain in memory. The data
// directory's flock makes this process its only writer, so the index is read
// from disk (and every record of each current chain rehashed) once at startup
// and then updated by each commit. Requests never read head files.
//
// A vaultState is immutable once published: a commit builds a new state and
// replaces the pointer.
type vaultState struct {
	// records is the committed chain, anchor snapshot first; the last record
	// is the head. Empty only when err is set.
	records []snapshot
	// used is how much of records' array the states sharing it hold: a
	// commit appends in place only to the longest of them (advance).
	used *int
	// writeKey is the SHA-256 of the vault's write key: every write must
	// present the key (constant-time comparison of the hashes).
	writeKey [32]byte
	// err is why startup verification rejected this vault. Such a vault is
	// never served or overwritten until an administrator repairs it and
	// restarts the server.
	err error
}

func (v *vaultState) head() snapshot   { return v.records[len(v.records)-1] }
func (v *vaultState) anchor() snapshot { return v.records[0] }

// names lists the file names of the chain's records.
func (v *vaultState) names() map[string]bool {
	names := make(map[string]bool, len(v.records))
	for _, record := range v.records {
		names[recordName(record.Version, record.delta)] = true
	}
	return names
}

// advance is the state after committing next on top of v (nil for a new
// vault) under write-key hash key.
func (v *vaultState) advance(next snapshot, key [32]byte) *vaultState {
	if !next.delta {
		return &vaultState{records: []snapshot{next}, writeKey: key}
	}
	h := v.head()
	next.total = h.total + uint64(next.Size)
	// Appending in place keeps a commit's cost independent of the chain's
	// length. Readers of v never look past its length; a slot another
	// state may already hold (a commit that never published, say) is never
	// overwritten: then the chain is copied. Commits are serialized by the
	// vault lock, which also guards used.
	n := len(v.records)
	records, used := v.records, v.used
	if used == nil || *used != n || cap(records) == n {
		records = append(make([]snapshot, 0, 2*n+1), v.records...)
		used = new(int)
	}
	*used = n + 1
	return &vaultState{records: append(records, next), used: used, writeKey: key}
}

// loadVault verifies the vault in dir, whose listing is files. It returns
// nil for a directory without a head that holds only snapshots and staging
// files (onlySnapshots): a vault that does not exist yet, or whose head was
// lost. Any other failure, a missing head beside a delta or a blob
// included, rejects the vault.
func loadVault(dir, id string, files []os.DirEntry) *vaultState {
	if !slices.ContainsFunc(files, func(f os.DirEntry) bool { return f.Name() == "head" }) {
		if onlySnapshots(files) {
			return nil
		}
		return &vaultState{err: errors.New("head is missing but deltas or blobs remain")}
	}
	h, err := readHead(dir)
	if err == nil {
		var top snapshot
		if top, err = readRecord(dir, h.record); err == nil {
			var records []snapshot
			if records, err = chain(dir, id, top); err == nil {
				return &vaultState{records: records, writeKey: h.writeKey}
			}
		}
	}
	return &vaultState{err: err}
}

// onlySnapshots reports whether a vault directory without a head, listed
// as files, holds only snapshots and staging files. Such a directory is
// left by an interrupted first commit, or by a lost head after acknowledged
// uploads: a first upload continues it and keeps its snapshots as history.
// A delta or a blob there carries edits that a new snapshot would
// supersede, so such a vault is rejected instead, for its repair.
func onlySnapshots(files []os.DirEntry) bool {
	for _, f := range files {
		name := f.Name()
		if !strings.HasPrefix(name, ".pending-") && !(strings.HasSuffix(name, ".vault") && f.Type().IsRegular()) {
			return false
		}
	}
	return true
}

// loadStorage reads every vault directory under root/vaults once: it
// verifies each vault into the index and returns each listing it read, for
// the startup cleanup to decide from. A directory that cannot be listed is
// a rejected vault: kept, counted and not served.
func loadStorage(root string) (index map[string]*vaultState, listings map[string][]os.DirEntry, err error) {
	entries, err := readDir(filepath.Join(root, "vaults"))
	if err != nil {
		return nil, nil, err
	}
	index = make(map[string]*vaultState, len(entries))
	listings = make(map[string][]os.DirEntry, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name(), 16) {
			continue
		}
		dir := filepath.Join(root, "vaults", e.Name())
		var state *vaultState
		if files, err := readDir(dir); err != nil {
			state = &vaultState{err: fmt.Errorf("unreadable vault directory: %w", err)}
		} else {
			listings[e.Name()] = files
			state = loadVault(dir, e.Name(), files)
		}
		if state == nil {
			continue
		}
		if state.err != nil {
			log.Printf("vault %s is not served: %v", e.Name(), state.err)
		}
		index[e.Name()] = state
	}
	return index, listings, nil
}

// loadIndex reads and verifies every vault under root/vaults.
func loadIndex(root string) (map[string]*vaultState, error) {
	index, _, err := loadStorage(root)
	return index, err
}

// state is a vault's committed state, or nil if it has none yet.
func (s *server) state(id string) *vaultState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vaults[id]
}

// publish records a commit whose head is visible on disk and wakes the
// requests waiting for this vault to change. The caller holds the vault lock.
func (s *server) publish(id string, state *vaultState) {
	s.mu.Lock()
	s.vaults[id] = state
	delete(s.headless, id)
	if changed := s.watchers[id]; changed != nil {
		close(changed)
		delete(s.watchers, id)
	}
	s.mu.Unlock()
}

// watch returns the vault's current state and a channel closed by its next
// commit.
func (s *server) watch(id string) (*vaultState, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.watchers[id]
	if changed == nil {
		changed = make(chan struct{})
		s.watchers[id] = changed
	}
	return s.vaults[id], changed
}
