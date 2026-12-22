package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
)

// Storage limits. Instead of a byte quota reconstructed by scanning the data
// directory, uploads are admitted against the filesystem's free space: an
// upload must leave at least minFree bytes free. Per-upload size limits
// (maxVault, maxDelta), the chain limits and --keep bound each vault; the
// vault count bounds how many there are.
type limits struct {
	keep      int   // Snapshots retained per vault, including the current one.
	minFree   int64 // Bytes an upload must leave free on the data filesystem.
	maxVaults int   // Vaults that may exist.
}

// Upload overhead bound: a new head file.
const maxHeadBytes = maxHeadFile

// diskFree reports the bytes available to this process on path's
// filesystem. A variable so tests can simulate a small disk.
var diskFree = func(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// fitsLocked reports whether need more bytes leave the floor intact,
// counting the uploads already admitted. The caller holds s.mu.
func (s *server) fitsLocked(need int64) (bool, error) {
	free, err := diskFree(s.root)
	if err != nil {
		return false, err
	}
	return free-s.pending-need >= s.limits.minFree, nil
}

func (s *server) fits(need int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.fitsLocked(need)
	return ok && err == nil
}

// admit holds need bytes of free space for an upload while its body streams,
// pruning retained history if the disk is too full. Bytes already staged
// are counted twice until release; the floor errs on the safe side. It
// returns nil if the upload does not fit. The caller holds no vault lock.
func (s *server) admit(ctx context.Context, need int64) (release func(), err error) {
	for attempt := 0; ; attempt++ {
		s.mu.Lock()
		ok, err := s.fitsLocked(need)
		if ok && err == nil {
			s.pending += need
		}
		s.mu.Unlock()
		switch {
		case err != nil:
			return nil, err
		case ok:
			return sync.OnceFunc(func() {
				s.mu.Lock()
				s.pending -= need
				s.mu.Unlock()
			}), nil
		case attempt > 0:
			return nil, nil
		}
		// A vault that stays locked hides history that may be reclaimable:
		// report that (not a full disk) unless enough was freed anyway.
		removed, err := s.reclaim(ctx, need)
		if err != nil && !s.fits(need) {
			return nil, err
		}
		if err == nil && !removed {
			return nil, nil
		}
	}
}

// history lists a vault's snapshots other than current, oldest first.
// Commits are serialized per vault, so modification order is commit order.
func history(dir, current string) []os.FileInfo {
	files, _ := os.ReadDir(dir)
	var previous []os.FileInfo
	for _, e := range files {
		if strings.HasSuffix(e.Name(), ".vault") && e.Name() != current+".vault" {
			if i, err := e.Info(); err == nil {
				previous = append(previous, i)
			}
		}
	}
	sort.Slice(previous, func(i, j int) bool { return previous[i].ModTime().Before(previous[j].ModTime()) })
	return previous
}

// servable reports whether the index holds a verified state for id.
func servable(state *vaultState) bool { return state != nil && state.err == nil }

// reclaim removes retained snapshots (and the deltas chained to them), the
// oldest first across all vaults, until need bytes fit above the floor.
// Current chains and vaults that failed verification are never touched. It
// reports whether anything was removed, and the lock error (errVaultBusy or
// the request's) that stopped it early. The caller holds no vault lock.
func (s *server) reclaim(ctx context.Context, need int64) (removed bool, err error) {
	type retained struct {
		id   string
		file os.FileInfo
	}
	s.mu.Lock()
	ids := make([]string, 0, len(s.vaults))
	for id, state := range s.vaults {
		if servable(state) {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	var candidates []retained
	for _, id := range ids {
		release, err := s.lockVault(ctx, id)
		if err != nil {
			return false, err
		}
		if state := s.state(id); servable(state) {
			for _, file := range history(filepath.Join(s.root, "vaults", id), state.anchor().Version) {
				candidates = append(candidates, retained{id, file})
			}
		}
		release()
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].file.ModTime().Before(candidates[j].file.ModTime()) })
	for _, old := range candidates {
		if s.fits(need) {
			break
		}
		dir := filepath.Join(s.root, "vaults", old.id)
		release, err := s.lockVault(ctx, old.id)
		if err != nil {
			return removed, err
		}
		// Retention, another reclaim or a commit may have run since the
		// scan: recheck that this is still history, never the anchor.
		if state := s.state(old.id); servable(state) && old.file.Name() != state.anchor().Version+".vault" &&
			removeSnapshot(filepath.Join(dir, old.file.Name())) == nil {
			removed = true
			_ = syncDirectory(dir)
			s.pruneChains(dir, old.id, state)
		}
		release()
	}
	// Superseded chains that downloads still read free their space when
	// those end: like a busy vault, that is not proof of a full disk.
	if !s.fits(need) && s.readersHoldSpace() {
		return removed, errVaultBusy
	}
	return removed, nil
}

// readersHoldSpace reports whether a download reads a superseded chain
// (pinChain), whose files stay until it ends.
func (s *server) readersHoldSpace() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, anchors := range s.pins {
		state := s.vaults[id]
		for anchor := range anchors {
			if !servable(state) || anchor != state.anchor().Version {
				return true
			}
		}
	}
	return false
}

// vaultCount counts the vaults that exist, are being created or are
// headless. The caller holds s.mu.
func (s *server) vaultCount() int {
	n := len(s.vaults)
	for id := range s.headless {
		if _, ok := s.vaults[id]; !ok {
			n++
		}
	}
	return n
}

// claimVault counts a vault that is about to get its first head against the
// vault limit (a headless one already counts). The caller holds the vault
// lock; unclaimVault undoes a claim whose commit never published a head.
func (s *server) claimVault(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vaults[id]; !ok {
		if !s.headless[id] && s.vaultCount() >= s.limits.maxVaults {
			return false
		}
		s.vaults[id] = nil
	}
	return true
}

// unclaimVault ends a claim. A failed first commit may leave its snapshot:
// the directory is then headless, as after a restart (also when it cannot
// be listed: never a lower count).
func (s *server) unclaimVault(id string) {
	files, err := readDir(filepath.Join(s.root, "vaults", id))
	leftover := (err != nil && !errors.Is(err, os.ErrNotExist)) || len(snapshotFiles(files)) > 0
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.vaults[id]; ok && state == nil {
		delete(s.vaults, id)
		if leftover {
			s.headless[id] = true
		}
	}
}

// roomForVault is the early, unlocked form of claimVault's check.
func (s *server) roomForVault(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.vaults[id]
	return exists || s.headless[id] || s.vaultCount() < s.limits.maxVaults
}
