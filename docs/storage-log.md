# Authenticated transaction storage (format 1)

Single-file vaults rewrite, re-encrypt and fsync every item on every save. A
vault migrated to transaction storage instead commits each change as one small
encrypted frame inside a small manifest (one fsync), spills accumulated frames
to an append-only log, and rewrites the whole vault only when it compacts. Implementation: `crates/pm-core/src/vault/persistence/log.rs`.

## Scope and rollout

The schema-2/3 portable encrypted snapshot stays the interchange format for
backups, exports, cloud synchronization and mobile transfers. Migration is
explicit: `pm storage migrate`, or Tools → Vault security → Storage format on
the desktop (`ServerCommand::Storage`, local protocol 10). Unmigrated vaults
keep the single-file atomic writer and no client migrates automatically.
`storage.new_vaults = "transaction"` in `config.toml` (`pm config
--new-vault-storage`, desktop Settings → Security) creates new desktop vaults
in this format; the default stays `single-file` until Windows and Android field
evidence supports default-on (see *Follow-up*).

Migration and discarding the recovery copy are irreversible, so the service
re-verifies the person first: the request carries the unlocked vault's master
password or key-file path, compared in constant time against the session's
cached key (a password only matches a password session, a key file only a
key-file session), under the shared unlock throttle, and wiped after the
check. `pm storage status` reports the format, committed frames since the last
checkpoint, bytes on disk and whether `legacy-recovery.enc` remains.

| Consumer | Migrated vault |
|---|---|
| Desktop server, CLI (`lookup_vault`, `unlock_selected_vault`) | Opens and saves through the log. |
| Cloud sync (`Vault::sync_path`, unchanged engine and wire format) | Works through a materialized snapshot (below). |
| Encrypted backup / export | Work from the unlocked state; output is portable single-file data. |
| Backup restore, cloud download, import into a new vault | Always create single-file vaults. |
| Vault creation (`pm new`, desktop) | Single-file unless `storage.new_vaults = "transaction"`; then migrated at once and the (empty) recovery copy removed. A failed migration leaves a working single-file vault and a status warning. |
| Android host (app-private `filesDir/vaults`) | Opens and saves through the log with a password, key file or biometrics; no migration UI yet (see *Android*). |
| Android file picker (`import_vault`), portable-only hosts (`lookup_vault_in`) | Refuse a manifest with a clear message; picked documents stay single-file. |
| Older binaries | Reject encrypted file version 2 before any decode. |
| Vault deletion (`delete_vault`) | Removes the manifest (the vault), then its storage directory and snapshot. |

## Layout

```
<name>.enc                 manifest: encrypted file version 2 (old binaries refuse it)
<stem>.snapshot            cache: portable snapshot of the committed state, for sync
<name>.enc.storage/        private directory (0700)
  lock                     writer lock file; never replaced or removed
  <generation>.checkpoint  immutable sealed record of every item
  <generation>.log         length-prefixed sealed frames; only the committed prefix counts
  snapshot-cache           sealed digest binding <stem>.snapshot to one commit
  legacy-recovery.enc      the pre-migration single-file vault, until discarded
```

Only `<name>.enc` is listed as a vault. `<stem>.snapshot` sits beside it so the
cloud binding path (`<stem>.sync.json`) is the same before and after migration.

## Key schedule and framing

Argon2id parameters and the vault encryption key are unchanged; the manifest
reuses the vault's KDF header, so the same password or key file opens it.

- Manifest key: `BLAKE3-derive_key("password-manager 2026-12 storage manifest v1", K)`.
  The header (including version byte 2) is AEAD associated data.
- Checkpoint, transaction and snapshot-cache keys:
  `derive_key("password-manager 2026-12 storage <purpose> v1", K ‖ vault_id ‖ epoch)`.
- The portable snapshot key `K` itself never encrypts a storage object.

Every object is `nonce(24) ‖ ciphertext ‖ tag(16)` under XChaCha20-Poly1305 with
a fresh random nonce, including retries after a crash: there is no nonce counter
that a crash or rollback could reuse. Associated data is fixed-width:
`"PMSTORE\0" ‖ format ‖ schema ‖ kind ‖ vault_id ‖ epoch ‖ generation ‖
sequence ‖ previous_digest`. Kinds: checkpoint (sequence = base, previous = 0),
transaction frame (absolute sequence, previous frame's digest; the first frame
chains from the checkpoint digest), snapshot cache (the commit's sequence and
digest).

A record is MessagePack `{document: <schema-3 vault document>, removed: [id]}`:
complete changed items (attachments inline in this version), explicit
tombstones, the vault revision and next item ID. Decoding reuses the
single-file document validation. A frame on disk is `len: u64 BE ‖ sealed`;
its digest is `BLAKE3(len ‖ sealed)`. A checkpoint's digest is BLAKE3 over a
domain label, its length, nonce and tag only: the AEAD tag, verified before
use, already authenticates every byte under a session-only key, and fresh
random nonces mean no other authentic checkpoint shares that identity, so
unlock does not hash a large checkpoint twice. It is decrypted in place.

The manifest is a named MessagePack map: format, schema, vault ID, epoch,
generation, checkpoint length and digest, base sequence/revision, committed
sequence/position/digest, revision, next item ID, and the portable item count
and byte total, and the **frame tail**: committed frames after the log's
committed length, in the same encoding and chain (at most 16 KiB). It must
satisfy `revision − base_revision = sequence −
base_sequence ≤ 256` (every frame advances the revision by exactly one).

## Commit

1. Take the layout lock (bounded wait, then "another process is saving this
   vault"). Authenticate the manifest with the session's cached credentials and
   require its commit identity `(epoch, generation, sequence, digest)` and
   revision to equal what this session last observed; otherwise fail with a
   conflict ("changed outside this session"). This rejects stale sessions in
   other processes and a manifest replayed during the session.
2. Enforce the portable size limit exactly as the single-file writer does:
   item sizes are counted for changed items only; the manifest keeps totals.
3. Truncate `<stem>.snapshot` to zero bytes if it holds a snapshot, so a sync
   that read it before this commit sees a change (`unchanged_since`).
4. Either add the frame to the manifest's tail, or, when the tail would exceed
   16 KiB, append the whole tail to the log in one write (truncate the
   uncommitted bytes, write, fsync the log) and empty it; or compact (below).
   A typical commit therefore costs one fsync (the manifest) instead of two;
   this matters most on Windows, where each flush costs milliseconds.
5. Write the manifest to a private temporary file, fsync, atomically replace
   `<name>.enc`, fsync the directory. Replacement is the commit point.
6. Memory and credentials are adopted after replacement, including when the
   directory fsync fails; that is reported as committed-but-durability-uncertain
   and must not be retried blindly. Durability equals the single-file writer.

A single-file session opened before another session migrated the vault refuses
to replace a manifest. Open reuses the manifest bytes already read to detect
the format, then reads the checkpoint and the log's committed prefix (not even
opening an empty log). It takes no lock and never writes, so read-only media can
unlock: the manifest is replaced atomically, checkpoints are immutable and the
committed prefix is append-only. If a concurrent compaction removed that
generation meanwhile, open retries once under the writer lock. The next append
truncates any torn log tail.

## Compaction, retention and rekey

A commit compacts instead of appending when the log and tail hold 256 frames or
more than `max(256 KiB, checkpoint/4)` bytes, when the credentials change (rekey or
a cloud snapshot under another key), for complete replacements (cloud apply,
full save) and on request (`Vault::compact_storage`). It writes a new
generation's checkpoint and empty log (each fsynced, installed without
clobbering, then the directory fsynced) before the manifest commit; until then
the old generation stays authoritative. After a durable commit, superseded
generations and interrupted temporary files are unlinked (best effort; retried
at the next compaction; interruption only retains encrypted files).

Unlinking removes old secrets from the active layout but is not secure erasure
on SSDs, copy-on-write filesystems, snapshots or backups. Password history and
trash kept by the application remain current data. `legacy-recovery.enc` holds
the pre-migration secrets under the old credentials until
`Vault::discard_storage_recovery` or the next rekey. Rekey starts a fresh random
epoch, so every object is rewritten under new subkeys; after the commit, old
generations and the recovery copy are removed so the old credentials no longer
open anything in the layout. Independently kept backups keep their original
credentials.

## Cloud and session lifetime

`Vault::sync_path` returns `<stem>.snapshot`. If its sealed cache record
authenticates for the current commit and the file's digest matches, the
existing bytes are returned unchanged (also across restarts), so ciphertext
randomization never manufactures a cloud edit. Otherwise the in-memory state
(which equals the authenticated commit) is encoded and encrypted with a fresh
nonce under the session's credentials and the cache record is rewritten.
Migration installs the original single-file bytes and cloud apply installs the
downloaded bytes as the snapshot, so existing bindings stay current. The engine
and wire format are unchanged.

The cached credentials live in `VaultStore::Log`, owned by the unlocked
`Vault`: they are never persisted, are replaced on rekey, wiped by
`Vault::zeroize`, and dropped with the session on lock or a panic that
discards it. While locked, no snapshot can be materialized; the binding file,
remote listings and downloads work as before, and a left-over
`<stem>.snapshot` is only trusted after an unlocked session authenticates its
cache record.

## Threat model

An attacker with write access to the files but not the key may read, delete,
truncate, reorder, splice, swap or replay individual files. Detected (open
fails closed, or a commit refuses): modified or truncated committed frames,
reordered or replayed frames (sequence and chain digest in the AAD), a
checkpoint or log from another generation, epoch or vault (AAD, digest and
identity checks), a manifest from another vault, a forged snapshot cache, and —
within a session — any manifest other than the one it last committed.
Uncommitted trailing bytes are ignored by design. Availability attacks
(deleting files) and size/timing leakage (frame sizes reveal roughly how much
changed) are out of scope, as for single-file vaults.

Not detectable without an external monotonic anchor: replay of an **entire
earlier layout**, or of an older manifest whose generation files still exist,
after a restart. That is the same limit as replacing a single-file vault with
an older copy (see SECURITY.md); compaction narrows the window by deleting old
generations. Cloud sync's authenticated revision checks keep rejecting older
snapshots as before.

## Validation and measurements

Tests (`log_tests.rs`, `sync.rs`): replay after every mutation kind, across a
tail spill; a property test against the in-memory model through inserts,
edits, trash, purges, batches, compactions and reopens, with frames kept in the
manifest, always spilled, or mixed; a fault injected at every write, fsync,
rename, directory-sync and cleanup boundary of embedded and spilled commits,
compaction, rekey, migration and cloud apply (disk opens as exactly the old or new state and the
session keeps working); tampering, truncation, reordering, cross-vault files;
torn tails; stale sessions, replayed manifests and the writer lock; the
single-file writer guard; snapshot equality with the portable format, cache
stability and forgery; backup/restore; deletion; exact size-limit parity; and
the unchanged cloud engine syncing a migrated vault. Benchmarks:
`storage_benchmarks` (docs/development.md).

## Android

The Android app keeps vaults in its app-private directory (`filesDir/vaults`),
which only its own process reads or writes, entirely through the Rust core:
Kotlin never touches vault files, Auto Backup and device transfer exclude every
domain (`data_extraction_rules.xml`, `allowBackup="false"`), and exported
snapshots go through `sync_path`, so they are portable single files. The layout
needs nothing Android lacks: atomic `rename`, file and directory `fsync`,
`flock` for the writer lock (several app processes or sessions are serialized
and stale ones refused), and 0700 directories. A process kill is a crash at an
arbitrary boundary, which the commit protocol already covers. So the mobile host
opens and saves migrated app-private vaults (`open_vault_contents` with
transaction storage enabled):

- Unlock reads the manifest once; the key-file binding, the biometric
  staleness check and the open all use those bytes.
- Biometric material binds the 38-byte prefix of the file biometric unlock
  reads: for a migrated vault the manifest's (format 2), which stays the same
  across commits and compaction until a rekey. Material enrolled before a
  migration is therefore stale, and the user re-enrolls after a password unlock.
- Deleting removes the manifest, then the storage directory and snapshot.
  Rekey recovery copies are portable snapshots under the old credentials.
- A picked document is one file. A manifest picked for import is refused
  ("…cannot be imported on its own…"); backups and cloud downloads always
  restore as new single-file vaults.

Nothing on Android migrates yet: a migration switch needs field evidence of
save latency and battery on real devices. Tests: `crates/pm-core/src/vault/mobile_storage_tests.rs`
(every unlock route, snapshot export and import refusal, tampering and
truncation, stale sessions, a storage fault at every boundary of embedded,
spilled and compacting saves, rekey and deletion).

## Follow-up

- Default-on for new desktop vaults (and possibly suggested migration of
  large vaults), after Windows/Android field evidence.
- Android: a migration switch in settings once device measurements justify it
  (the host already opens and saves migrated app-private vaults).
- Attachments as immutable encrypted blobs referenced by `(id, size, digest)`
  with lazy decryption, so edits to an item with attachments do not rewrite
  them, plus garbage collection; this version stores them inline in records.
- Parallel chunked checkpoint encoding for very large vaults.
