package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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
// directory sync for an established vault instead of the legacy four.
//
// Older servers read head.json through the symlink, find the magic instead
// of JSON, and refuse the vault; they never misread it. Uploaded bytes cannot
// pose as a record: every body is wrapped, and its version is chosen by the
// server after the body arrives.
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
	h = snapshot{Version: strings.TrimSuffix(target, ".vault"), Size: info.Size() - recordHeaderSize, record: true}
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

// rollbackStorage converts v2 storage back to the legacy layout an older
// binary reads, keeping every version identifier so clients see no change.
// It runs offline under server.lock. Per vault: a symlink head is first
// replaced by a durable legacy head.json naming the same version and size,
// then each v2 record is rewritten in place as bare ciphertext (staged,
// fsynced, renamed over the record, so a crash leaves either complete form).
// head() accepts a legacy head naming a not-yet-converted record, so an
// interrupted rollback is still served by this binary, and rerunning it
// finishes the job. Older binaries refuse such a vault (size mismatch) and
// never misread it. A vault whose head is a delta record cannot be converted
// offline (only clients can decrypt it): rollback refuses deltas for it, so
// the next updated client publishes a full snapshot, and reports it.
func (s *server) rollbackStorage() error {
	vaults := filepath.Join(s.root, "vaults")
	entries, err := os.ReadDir(vaults)
	if err != nil {
		return err
	}
	var pending []string
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name(), 16) {
			continue
		}
		dir := filepath.Join(vaults, e.Name())
		h, err := s.head(e.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("vault %s: %w", e.Name(), err)
		}
		if h.delta {
			// Only a client can turn a delta chain into a snapshot. Refusing
			// deltas makes the next updated client publish one.
			markLegacyReader(dir)
			pending = append(pending, e.Name())
			continue
		}
		// Deltas are reachable only from a delta head.
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, file := range files {
			if strings.HasSuffix(file.Name(), ".delta") {
				if err := removeSnapshot(filepath.Join(dir, file.Name())); err != nil {
					return err
				}
			}
		}
		if _, err := os.Readlink(filepath.Join(dir, "head.json")); err == nil {
			b, _ := json.Marshal(h)
			if err := atomicWrite(filepath.Join(dir, "head.json"), b); err != nil {
				return err
			}
		}
		files, err = os.ReadDir(dir)
		if err != nil {
			return err
		}
		converted := false
		for _, file := range files {
			if !strings.HasSuffix(file.Name(), ".vault") {
				continue
			}
			record, err := s.recordHead(dir, file.Name())
			if err != nil {
				continue // Legacy ciphertext, already converted or never a record.
			}
			if err := unwrapRecord(dir, record); err != nil {
				return err
			}
			converted = true
		}
		if converted {
			if err := syncDirectory(dir); err != nil {
				return err
			}
		}
	}
	if len(pending) > 0 {
		return fmt.Errorf("vaults %s end in delta records that older servers cannot serve; "+
			"run this server until an updated client syncs each of them (it now publishes a full "+
			"snapshot), then rerun --rollback-storage", strings.Join(pending, ", "))
	}
	return nil
}

// unwrapRecord replaces a v2 record with its bare ciphertext under the same
// name, preserving the modification time that orders retained history.
func unwrapRecord(dir string, h snapshot) error {
	path := filepath.Join(dir, h.Version+".vault")
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	n, err := io.Copy(out, io.NewSectionReader(in, recordHeaderSize, h.Size))
	if err == nil && n != h.Size {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = os.Chtimes(out.Name(), info.ModTime(), info.ModTime())
	}
	if err == nil {
		err = syncFile(out)
	}
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = renameSnapshot(out.Name(), path)
	}
	return err
}
