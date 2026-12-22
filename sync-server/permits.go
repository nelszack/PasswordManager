package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Creation permits. A write key is registered by the first snapshot of a
// vault ID, so without a check any device token that knows a vault's ID
// could claim it first (for example after an upgrade moved the old vaults
// aside) and lock its owner out. Creating a vault therefore needs a permit
// that the administrator issues for one device (--allow-create), optionally
// limited to one vault ID. It expires (--permit-ttl), and the first vault
// the device creates uses it up. Existing vaults need no permit: their
// write key authorizes every write.
//
// A permit is root/permits/<device credential ID>.json; at most one per
// device, so granting again replaces it. Using one is crash-safe: before a
// new vault's commit, the permit is durably marked claimed for that vault
// (under permitsMu, so one permit never starts two creations); after the
// commit publishes it is removed, and after a failed commit released. A
// claimed permit never authorizes another creation. On startup a claimed
// permit whose vault's head verifies is removed (used), one whose vault has
// no head is released, and one whose vault was rejected stays claimed until
// a start can tell (recoverPermits).
type permit struct {
	// Vault limits the permit to one vault ID; empty for any new vault.
	Vault   string    `json:"vault,omitempty"`
	Expires time.Time `json:"expires"`
	// Claimed names the vault a creation in progress uses it for.
	Claimed string `json:"claimed,omitempty"`
}

// errPermitClaimed refuses a creation while the permit is being used.
var errPermitClaimed = errors.New("permit claimed")

const maxPermitBytes = 4096

func permitPath(root, device string) string {
	return filepath.Join(root, "permits", device+".json")
}

// grantPermit writes a permit for device (a credential ID) valid for ttl
// from now, for vault (or any new vault when empty).
func grantPermit(root, device, vault string, ttl time.Duration, now time.Time) error {
	if !validID(device, 32) {
		return errors.New("invalid credential ID")
	}
	if vault != "" && !validID(vault, 16) {
		return errors.New("invalid vault ID")
	}
	if ttl <= 0 {
		return errors.New("permit-ttl must be positive")
	}
	if _, err := os.Stat(filepath.Join(root, "devices", device+".json")); err != nil {
		return errors.New("no device has this credential ID")
	}
	if err := os.MkdirAll(filepath.Join(root, "permits"), 0700); err != nil {
		return err
	}
	b, _ := json.Marshal(permit{Vault: vault, Expires: now.Add(ttl).UTC()})
	return atomicWrite(permitPath(root, device), b)
}

// readPermit reads device's permit.
func readPermit(root, device string) (permit, error) {
	var p permit
	if !validID(device, 32) {
		return p, errors.New("invalid credential ID")
	}
	f, err := os.Open(permitPath(root, device))
	if err != nil {
		return p, err
	}
	defer f.Close()
	err = json.NewDecoder(io.LimitReader(f, maxPermitBytes)).Decode(&p)
	return p, err
}

// allows reports whether p lets a device create vault id at now.
func (p permit) allows(id string, now time.Time) bool {
	return p.Claimed == "" && now.Before(p.Expires) && (p.Vault == "" || p.Vault == id)
}

// mayCreate reports whether device holds an unclaimed, unexpired permit to
// create vault id: the early check before an upload is read.
func (s *server) mayCreate(device, id string) bool {
	if s.openCreation {
		return true
	}
	p, err := readPermit(s.root, device)
	return err == nil && p.allows(id, time.Now())
}

// claimPermit durably marks device's permit as used for creating vault id
// before that vault's commit starts: errPermitClaimed (or a read error)
// when the device may not create it, another error when the claim could
// not be made durable.
func (s *server) claimPermit(device, id string) error {
	if s.openCreation {
		return nil
	}
	s.permitsMu.Lock()
	defer s.permitsMu.Unlock()
	p, err := readPermit(s.root, device)
	if err != nil {
		return errPermitClaimed
	}
	if !p.allows(id, time.Now()) {
		return errPermitClaimed
	}
	p.Claimed = id
	b, _ := json.Marshal(p)
	if err = atomicWrite(permitPath(s.root, device), b); err != nil {
		// Possibly visible but not durable: keep it claimed (unusable)
		// until the startup recovery decides.
		log.Printf("could not claim the creation permit of device %s: %v", device, err)
		return err
	}
	return nil
}

// releasePermit returns device's permit claimed for vault id after that
// vault's commit failed without publishing it.
func (s *server) releasePermit(device, id string) {
	if s.openCreation {
		return
	}
	s.permitsMu.Lock()
	defer s.permitsMu.Unlock()
	if err := unclaimPermit(s.root, device, id); err != nil {
		log.Printf("could not release the creation permit of device %s: %v", device, err)
	}
}

func unclaimPermit(root, device, id string) error {
	p, err := readPermit(root, device)
	if err != nil || p.Claimed != id {
		return err
	}
	p.Claimed = ""
	b, _ := json.Marshal(p)
	return atomicWrite(permitPath(root, device), b)
}

// usePermit removes device's permit after it created vault id. A permit
// that cannot be removed stays claimed, so it is never used again; the
// startup recovery removes it.
func (s *server) usePermit(device, id string) {
	if s.openCreation {
		return
	}
	s.permitsMu.Lock()
	defer s.permitsMu.Unlock()
	if err := removePermit(s.root, device); err != nil {
		log.Printf("creation permit of device %s (used for vault %s) not removed: %v", device, id, err)
	}
}

func removePermit(root, device string) error {
	if err := os.Remove(permitPath(root, device)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Join(root, "permits"))
}

// permitFate is what startup does with a permit a stopped creation claimed.
type permitFate int

const (
	// permitUsed: the vault's head was read and verified; the permit goes.
	permitUsed permitFate = iota
	// permitReleased: the vault has no head; the creation can be retried.
	permitReleased
	// permitUndecided: the vault was rejected; the claim stays for the
	// next start.
	permitUndecided
)

// recoverPermits settles the permits claimed by creations a stop
// interrupted, as fate says for each vault. Run before serving.
func recoverPermits(root string, fate func(id string) permitFate) error {
	entries, err := os.ReadDir(filepath.Join(root, "permits"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		device, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !validID(device, 32) {
			continue
		}
		p, err := readPermit(root, device)
		if err != nil || p.Claimed == "" {
			continue
		}
		switch fate(p.Claimed) {
		case permitUsed:
			err = removePermit(root, device)
		case permitReleased:
			err = unclaimPermit(root, device, p.Claimed)
		}
		if err != nil {
			return fmt.Errorf("creation permit of device %s: %w", device, err)
		}
	}
	return nil
}

func createRefused(w http.ResponseWriter) {
	http.Error(w, "creating a vault needs a creation permit from the server administrator (sync-server --allow-create)", http.StatusForbidden)
}
