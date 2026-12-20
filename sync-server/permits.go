package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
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
// device, so granting again replaces it.
type permit struct {
	// Vault limits the permit to one vault ID; empty for any new vault.
	Vault   string    `json:"vault,omitempty"`
	Expires time.Time `json:"expires"`
}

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

// permitted reports whether device holds an unexpired permit to create
// vault id.
func (s *server) permitted(device, id string) bool {
	if !validID(device, 32) {
		return false
	}
	f, err := os.Open(permitPath(s.root, device))
	if err != nil {
		return false
	}
	defer f.Close()
	var p permit
	if json.NewDecoder(io.LimitReader(f, maxPermitBytes)).Decode(&p) != nil {
		return false
	}
	return time.Now().Before(p.Expires) && (p.Vault == "" || p.Vault == id)
}

// usePermit consumes device's permit after it created a vault.
func (s *server) usePermit(device string) {
	if validID(device, 32) {
		_ = os.Remove(permitPath(s.root, device))
	}
}

func createRefused(w http.ResponseWriter) {
	http.Error(w, "creating a vault needs a creation permit from the server administrator (sync-server --allow-create)", http.StatusForbidden)
}
