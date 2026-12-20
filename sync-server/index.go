package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// The vault index keeps every vault's committed chain in memory. The data
// directory's flock makes this process its only writer, so the index is read
// from disk (and every record header verified) once at startup and then
// updated by each commit. Requests never read head links or record headers.
//
// A vaultState is immutable once published: a commit builds a new state and
// replaces the pointer. Per-vault data that later needs to live as long as
// the vault (for example change notifications) belongs here.
type vaultState struct {
	// records is the committed chain, anchor snapshot first; the last record
	// is the head. Empty only when err is set.
	records []snapshot
	// err is why startup verification rejected this vault. Such a vault is
	// never served or overwritten until an administrator repairs it and
	// restarts the server.
	err error
}

func (v *vaultState) head() snapshot   { return v.records[len(v.records)-1] }
func (v *vaultState) anchor() snapshot { return v.records[0] }

// advance is the state after committing next on top of v (nil for a new vault).
func (v *vaultState) advance(next snapshot) *vaultState {
	if !next.delta {
		return &vaultState{records: []snapshot{next}}
	}
	// Full-slice expression: never append into a slice a reader may hold.
	return &vaultState{records: append(v.records[:len(v.records):len(v.records)], next)}
}

// readHead reads and verifies the record head.json links to.
func readHead(dir string) (snapshot, error) {
	target, err := os.Readlink(filepath.Join(dir, "head.json"))
	if err != nil {
		return snapshot{}, err // Missing (os.ErrNotExist), or not a v2 head link.
	}
	if strings.HasSuffix(target, ".delta") {
		return deltaHead(dir, target)
	}
	return recordHead(dir, target)
}

// loadVault verifies a vault's head and whole chain. It returns nil for a
// directory without a head (an abandoned first commit).
func loadVault(dir string) *vaultState {
	h, err := readHead(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		var records []snapshot
		if records, err = chain(dir, h); err == nil {
			return &vaultState{records: records}
		}
	}
	return &vaultState{err: err}
}

// loadIndex reads every vault under root/vaults.
func loadIndex(root string) (map[string]*vaultState, error) {
	entries, err := os.ReadDir(filepath.Join(root, "vaults"))
	if err != nil {
		return nil, err
	}
	index := make(map[string]*vaultState, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name(), 16) {
			continue
		}
		state := loadVault(filepath.Join(root, "vaults", e.Name()))
		if state == nil {
			continue
		}
		if state.err != nil {
			log.Printf("vault %s is not served: %v", e.Name(), state.err)
		}
		index[e.Name()] = state
	}
	return index, nil
}

// state is a vault's committed state, or nil if it has none yet.
func (s *server) state(id string) *vaultState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vaults[id]
}

// publish records a commit whose head link is visible on disk. The caller
// holds the vault lock.
func (s *server) publish(id string, state *vaultState) {
	s.mu.Lock()
	s.vaults[id] = state
	s.mu.Unlock()
}
