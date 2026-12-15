package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A v2 snapshot is PMS2 || SHA-256(domain || version || be64 length)[:16] ||
// ciphertext. The head symlink names <version>.vault. The digest binds the
// format, snapshot version and ciphertext length, so truncation, tears and
// renamed records are detected; ciphertext integrity remains end-to-end via
// the client's authenticated encryption. A keyed MAC would add nothing: its
// key would sit beside the records it protects.
//
// Commit order: stage and fsync the record, rename it into the vault
// directory, rename a fresh symlink over head.json, then fsync the vault
// directory, which persists both entries (and the symlink, stored in its
// inode) before the upload is acknowledged. That is one file sync and one
// directory sync for an established vault.
//
// Uploaded bytes cannot pose as a record: every body is wrapped, and its
// version is chosen by the server after the body arrives.
const recordHeaderSize = 20

var recordMagic = []byte("PMS2")

func recordHeader(version string, size int64) []byte {
	digest := sha256.New()
	digest.Write([]byte("pm-sync snapshot metadata v2\x00"))
	id, _ := hex.DecodeString(version)
	digest.Write(id)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(size))
	digest.Write(length[:])
	header := make([]byte, recordHeaderSize)
	copy(header, recordMagic)
	copy(header[4:], digest.Sum(nil)[:16])
	return header
}

func (s *server) recordHead(dir, target string) (snapshot, error) {
	var h snapshot
	if !strings.HasSuffix(target, ".vault") || !validID(strings.TrimSuffix(target, ".vault"), 16) {
		return h, errors.New("invalid v2 snapshot link")
	}
	f, err := os.Open(filepath.Join(dir, target))
	if err != nil {
		return h, fmt.Errorf("invalid v2 snapshot: %v", err)
	} // A dangling head is corruption, not a missing vault.
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return h, err
	}
	h = snapshot{Version: strings.TrimSuffix(target, ".vault"), Size: info.Size() - recordHeaderSize}
	if !info.Mode().IsRegular() || h.Size <= 0 || h.Size > maxVault {
		return snapshot{}, errors.New("invalid v2 snapshot size")
	}
	header := make([]byte, recordHeaderSize)
	if _, err := io.ReadFull(f, header); err != nil {
		return snapshot{}, err
	}
	if !bytes.Equal(header, recordHeader(h.Version, h.Size)) {
		return snapshot{}, errors.New("invalid v2 snapshot header")
	}
	return h, nil
}

// publishHead leaves the prior head intact until the rename. The snapshot data
// is already synced; syncing the directory commits both the snapshot name and
// the symlink replacement. A failure after rename has the same uncertain/visible
// semantics as atomicWrite. Never prune anything after such a failure.
func publishHead(dir, target string) error {
	pending := filepath.Join(dir, ".pending-"+randomID())
	if err := os.Symlink(target, pending); err != nil {
		return err
	}
	defer os.Remove(pending)
	if err := renameSnapshot(pending, filepath.Join(dir, "head.json")); err != nil {
		return err
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("%w: %w", errNotDurable, err)
	}
	return nil
}
