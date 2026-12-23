# Vault keys and transaction storage (encrypted format 3, storage format 2)

Every vault on every platform is stored as **transaction storage**: each change
is committed as one small encrypted frame inside a small manifest (one fsync),
accumulated frames spill to an append-only log, and the whole vault is rewritten
only when it compacts. The single-file portable snapshot remains the
**interchange format** (encrypted backups' payload, exports, cloud transfers,
mobile file transfers) and is never the live store. Every object is encrypted
under subkeys of one random **data key**, which the password or key file only
wraps. Implementation: `crates/pm-core/src/encryption.rs` (keys and headers),
`crates/pm-core/src/kdf.rs` (KDF budget),
`crates/pm-core/src/vault/persistence/log.rs` (storage).

## Keys

```
password ──Argon2id(profile, salt)──┐
                                     ├─► KEK ──XChaCha20-Poly1305 wrap──► key block (in every header)
key file ──BLAKE3(keyfile) ‖ salt───┘                    │
                                                         ▼
                              random 256-bit data key (never stored in the clear)
                                                         │
             BLAKE3 derive_key("password-manager 2026-12 vault v3 <purpose> v1", data key ‖ context)
                                                         │
   ┌──────────────┬──────────────┬───────────────────────┼──────────────────┬──────────────┬───────────┐
 snapshot     manifest     storage checkpoint/      sync delta /         passkey PIN   attachment blob,
 payload      payload      transaction/snapshot     sync base                          sync-write v1
                           cache                                                       (reserved)
```

| Subkey (`<purpose>`) | Context | Encrypts |
|---|---|---|
| `snapshot` | — | the payload of a portable snapshot (header is AAD) |
| `storage manifest` | — | the payload of the local manifest |
| `storage checkpoint`, `storage transaction`, `storage snapshot cache` | vault ID ‖ storage epoch | storage objects (below) |
| `storage strength` | vault ID ‖ storage epoch | kept password-strength scores ([below](#strength-scores)) |
| `sync delta` | vault ID | cloud delta records ([sync-deltas.md](sync-deltas.md)) |
| `sync base` | vault ID ‖ BLAKE3(key block) | this device's sealed sync base |
| `passkey pin` | vault ID | this device's passkey PIN record |
| `attachment blob` | — | reserved for attachments as separate blobs |
| `sync-write` | — | reserved: a write-authorization key a later sync revision may give the server |

Every derivation label is versioned and used for exactly one purpose; no key
encrypts two kinds of object. The data key itself never encrypts anything.

### Header and key block

Every encrypted vault file (portable snapshot or manifest) starts with a
131-byte header, all of which is AEAD associated data:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | magic `PMVAULT\0` |
| 8 | 1 | encrypted format `3` (1 and 2 are refused, above 3 is "newer release") |
| 9 | 1 | kind: `1` portable snapshot, `2` storage manifest |
| 10 | 97 | **key block**: KDF profile (1) ‖ credential generation (8, big-endian, ≥ 1) ‖ salt (16) ‖ wrap nonce (24) ‖ wrapped data key (32) ‖ wrap tag (16) |
| 107 | 24 | payload nonce |

then the XChaCha20-Poly1305 ciphertext and its 16-byte tag (147 bytes of
overhead in all). The data key is wrapped with XChaCha20-Poly1305 under the KEK
with associated data `"password-manager 2026-12 vault v3 key wrap\0" ‖ 3 ‖
profile ‖ generation ‖ salt`, so a header cannot be re-labelled to another
profile, generation or salt.
The manifest and every snapshot of a vault carry the same key block, so a
downloaded snapshot opens with the same password as the vault it came from.

Every copy's payload is sealed with the **whole header** as its associated
data: magic, format, kind, the key block with its generation, and the payload
nonce (`encrypt_framed` seals with `&header`, `decrypt_kind` opens with
`aad: header.bytes`, both in `crates/pm-core/src/encryption.rs`). Copies of one
vault keep the same data key across credential changes, so a server holding two
of them could try to splice one copy's payload onto the other's key block, to
attach old contents to a newer generation or the reverse. The splice changes
the associated data, so it fails authentication under either set of
credentials, and also for a session that already holds the data key
(`a_payload_cannot_be_spliced_onto_another_copys_key_block` in
`encryption_tests.rs`). Delta records carry no key block; their sync base
binds them to the key block of the snapshot they follow (below).

The **credential generation** orders credential changes. A new vault (and a
new backup's fresh data key) starts at 1; every credential change (rewrap) and
every data-key rotation writes the next generation after the session's own;
a download or an adopted key block keeps its generation. Because a device's
own generation is never below a generation it has synchronized, a change
always orders after everything that device has seen. Generation 0 is refused.

A credential change takes the session's generation + 1 without asking the
server, so it works offline and never waits on the network. The cost: a
change made on a device that has not seen another device's later change
(itself at a higher generation) loses to it at the next sync, and this
device's new password then opens a recovery copy, with a notice that says
so. Syncing before a credential change avoids that; the clients do not force
it, because a sync just before the change could itself adopt the other
device's credentials. (A v2 client may fetch the cloud key block first and
write `max(local, cloud) + 1`; the merge rule is unchanged by that.)

Nonces are 192-bit random everywhere (wrap, payload, every storage object),
including retries after a crash: there is no counter that a crash or rollback
could reuse.

### KDF profiles and budget

A header names a **profile** from an allowlist, never raw parameters:

| Byte | Profile | KEK |
|---:|---|---|
| 0 | key file | `BLAKE3-derive_key("password-manager 2026-12 vault v3 key-file kek v1", BLAKE3(key file) ‖ salt)` |
| 1 | Argon2id v1 | Argon2id, 64 MiB, 3 passes, 4 lanes (all platforms, including phones) |

Any other byte fails with "unsupported vault KDF profile" while the header is
parsed, before anything is allocated (the test profile `0xf0` exists only in
unit-test builds). Formats 1 and 2 put attacker-chosen Argon2 parameters (up to
1 GiB) in the header; format 3 bounds the work any file can demand.

Every Argon2 run in the process goes through one bounded executor
(`crate::kdf`): concurrent derivations share a memory budget (64 MiB on
Android, so one at a time; 256 MiB elsewhere, four at a time), at most four
callers wait for room, each for at most 30 seconds, and the rest fail at once
with "too many unlock attempts are running" (`ResponseCode::Busy`, not a
wrong password or a conflict). A panicking derivation releases its share. The unlock throttle
still limits guessing; the budget bounds memory. A refused derivation checked
no credential, so unlock, vault deletion, rotation, password-encrypted backups
and passkey confirmation return it as the retryable `Busy` response code (6)
and record no attempt in the throttle (`VaultError::Busy`, kept typed through
snapshot encryption; credential confirmation returns `Result<bool, _>`).
Clients treat it as contention, not a changed session: the desktop keeps the
session, drafts and pending passkey confirmations, and the Android envelope
reports code `busy`. An Android credential change derives the new key block
before it writes a recovery copy or locks, so a refusal changes nothing.

A session caches the data key and key block, never the password or KEK. A
session that holds the data key opens any file whose key block wraps it and
adopts that file's key block, which is how a credential change made on another
device arrives with its snapshot. Deltas carry no key block, so a device that
downloads a chain (anchor snapshot plus deltas) adopts and persists the
anchor's key block, and so do materialized cloud copies.

Credentials cannot be merged, so when two copies of a vault meet (a conflict
merge, or applying a cloud copy) exactly one key block wins, and every device
decides the same way from the two blocks alone (`KeyChoice` in
`encryption.rs`):

1. The higher credential generation wins.
2. At the same generation with different blocks, two devices changed
   credentials concurrently. The block with the lexicographically larger
   BLAKE3 digest wins, so both devices settle on it instead of alternating.
3. The same block: nothing to choose.

A conflict merge encrypts the merged state under the winner. Applying a cloud
copy (a device with no local change) installs the cloud key block, so it is
refused when the local block wins ("Cloud copy carries older credentials than
this vault"); a conflict review then keeps the local credentials. The sync base
(below) has no say in this; it only decides whether an upload can be a delta.

Nobody loses a credential silently. A conflict resolution keeps both full
encrypted copies as recovery copies before it commits. When applying a cloud
copy settles a concurrent change against this device, the engine first saves
the local snapshot (under this device's credentials) as a
`recovery-credentials-` copy, then applies. Every recovery copy is named
`<kind prefix><vault id>-<suffix>.enc`. The suffix is random, except for the
apply's copy (`cloud::recovery::keep_credentials`), where up to four
candidate suffixes are derived from the snapshot it keeps (BLAKE3 with its
own context over a counter, the payload and the key block). A retry of an
apply that failed, with the vault unchanged, finds the copy an earlier
attempt made instead of adding a full copy on every attempt. It relies on an
existing copy only while that copy is still exactly the snapshot: a regular
file with the same bytes (so the same key block and authenticated payload),
its sync checkpoint, and no transaction storage. A copy that was unlocked
(converted), rekeyed, edited, damaged or partly deleted since is left as it
is, and the next candidate gets a fresh copy. Nothing is overwritten or
deleted. When all four are taken by such copies, the apply is refused until
the person deletes recovery copies. An apply that fails after its copy was
made names the copy in its error. No lock covers the copy: an unconverted
copy has no storage, so no writer lock, until something unlocks it. The
check runs under the vault's owner directly before the apply, which keeps the
window in which another session could rekey that copy short.

The credential notice is computed, not stored (`cloud::recovery::notice`).
Every sync, resolve and sync-status reply, success or error, lists this
vault's sync recovery copies whose key block differs from the session's (an
unreadable header counts as different) and that the person has not
dismissed. It is computed under the vault owner, so no apply is between
installing its copy and committing. It reaches the person as `Synced::notice`,
`SyncError::notice`, `Resolved::notice` and `Status::notice`: the desktop cloud
warning (each background sync recomputes it), the CLI message, and the Android
dialog, which the mobile error envelope also feeds. A lost reply, a crash or a
dropped connection loses nothing: the next reply recomputes the same notice
from the copies. Only real changes are announced:

- Before an apply commits, its copy has the session's credentials. A copy
  left by an apply that failed (whose error named it), or by a crash before
  it, is not announced.
  It is never removed automatically either: matching credentials do not make
  it redundant. The person can unlock and edit it, even from another session
  while this one syncs, and no lock covers both. It stays listed among the
  recovery copies until the person deletes them (a confirmed action).
- After the apply commits (even when the directory sync that confirms it, or
  the checkpoint write, failed: `Applied::unconfirmed`), the session holds
  the cloud key block, so the copy differs and is announced.
- A resolution copy with the vault's own credentials stays the same way, also
  unannounced. Any copy is announced once the vault's credentials change.

The notice stays until the person dismisses it or deletes the copies.
Dismissing (Android **OK** on the dialog, desktop **Dismiss notice**, or
`pm sync recovery-copies --dismiss`) records the names of the copies the
shown notice lists in `<vault>.sync-dismissed` beside the checkpoint
(`cloud::recovery::dismiss`). A copy announced later is not covered. Losing
that file only shows the notice again. The list names only copies that
still exist, and reading and writing share one 1 MiB limit (over ten
thousand names). A dismissal that would not fit fails with an error, instead
of reporting success and then reading as empty.

What this guarantees, and what a malicious server can do:

- The generation is inside the key block and part of the wrap's associated
  data, so only a holder of a credential that opens the block wrote it. The
  server cannot raise or lower it, or attach it to another block.
- A replayed, restored or withheld copy carries a generation no higher than
  one this device already has, so it is never adopted, whatever its revision.
  Applying it is refused; a merge keeps the local credentials. (The revision
  check still rejects replays for item data, as before.)
- Withholding a credential change only delays it: once the server serves a
  copy with the higher generation, every device adopts it.
- A concurrent change converges on one block on every device, with the other
  credentials kept in a recovery copy and the person told.
- The server still decides which genuine copies a device sees and when; it
  cannot make a device adopt a credential that is older than one it has.
  Rotating the data key is the way to retire credentials known to be exposed.

Every synchronized device keeps a sealed sync base for deltas. It records the
digest of the key block the cloud held at its checkpoint, in its key derivation
and associated data, and a delta is uploaded or applied only from a base that
names the session's own key block: after a credential change the next upload
is a full snapshot carrying the new key block. An upload records the key block
it uploaded; when a rewrap or rotation finished during the transfer, the
session holds another block, so no base is kept and the next upload is a full
snapshot. A missing or stale base (a fresh download, a crash before a base was
written) only costs a full transfer.

## Credential change (rewrap) and data-key rotation

| | Credential change (`pm rekey`, desktop and Android "change credentials") | Data-key rotation (`pm storage rotate-key`) |
|---|---|---|
| Needs | the unlocked session (+ the new password or key file) | the vault's current password or key file, re-verified under the unlock throttle |
| Data key | unchanged | new random key |
| Writes | one manifest: new key block and one empty frame (revision + 1); checkpoint, log and epoch untouched | a compacting commit: new epoch, new generation, every object rewritten; old generations removed |
| Sync | the next upload is one full snapshot carrying the new key block at the next credential generation (the sync base names the old block, so no delta); deltas resume after it | the next upload is a full snapshot; other devices' sessions cannot decrypt it and ask to unlock a comparison copy with the vault's credentials |
| Biometric enrollment (Android) | still opens the vault (it binds the data key) | stale; re-enroll after a password unlock |
| Passkey PIN, sync anchors | survive | PIN must be set again; anchors restart from the full snapshot |

**A rewrap does not revoke anyone who captured the data key** (from a
compromised device's memory, a biometric enrollment, or an earlier rotation's
leftovers): they can still read every current and future object until the data
key is rotated. Rotate after a suspected compromise, not just change the
password. Even a rotation cannot reach copies made before it: encrypted
backups, other devices' local storage, old server snapshots and recovery copies
(rekey, sync and conflict) keep the old key until they are deleted.

The manifest replacement is the commit point of both operations: a crash before
it leaves the old credentials working, after it the new ones, never neither
(tested at every storage boundary and with abrupt process exits). A key file
generated for a credential change is removed again if the commit did not
happen.

## Consumers

| Consumer | Behaviour |
|---|---|
| Vault creation (`pm new`, desktop, Android) | A new layout under a fresh data key; the name must be free. |
| Desktop server, CLI, Android host | Open and save through the log. |
| A portable snapshot at a vault name (cloud download, `pm sync pull --copy`, conflict and Android rekey recovery copies, a file copied in by hand) | Converted to transaction storage on its first successful unlock; the original bytes stay as the sync snapshot, so a cloud binding stays current. A wrong credential converts nothing. |
| Backup restore, import into a new vault | Create a new layout directly. |
| Cloud sync (unchanged wire format) | Detects local changes from a state token, applies cloud deltas as one transaction, and materializes a portable snapshot only for a full upload or a recovery copy (below). |
| Encrypted backup / export | Work from the unlocked state; output is portable. |
| Android file picker (`import_vault`) | A portable snapshot is accepted; a manifest is refused ("…cannot be imported on its own…"). |
| Vault deletion | Removes the manifest (the vault), then its storage directory and snapshot. |

`pm storage status` (desktop protocol `ServerCommand::Storage`) reports the
vault file, committed frames since the last checkpoint and bytes on disk;
`pm storage compact` folds the log into a checkpoint. There is no storage
setting and no migration command any more.

## Layout

```
<name>.enc                 manifest: encrypted format 3, kind 2
<stem>.snapshot            cache: portable snapshot of the committed state, for sync
<name>.enc.storage/        private directory (0700)
  lock                     writer lock file; never replaced or removed
  <generation>.checkpoint  immutable sealed record of every item
  <generation>.log         length-prefixed sealed frames; only the committed prefix counts
  snapshot-cache           sealed digest binding <stem>.snapshot to one commit
  strength                 sealed password-strength scores (derived data, below)
```

Only `<name>.enc` is listed as a vault. `<stem>.snapshot` sits beside it so the
cloud binding path (`<stem>.sync.json`) is the same before and after a
downloaded snapshot is converted.

## Framing

Every storage object is `nonce(24) ‖ ciphertext ‖ tag(16)` under its subkey.
Associated data is fixed-width: `"PMSTORE\0" ‖ format ‖ schema ‖ kind ‖
vault_id ‖ epoch ‖ generation ‖ sequence ‖ previous_digest`. Kinds: checkpoint
(sequence = base, previous = 0), transaction frame (absolute sequence, previous
frame's digest; the first frame chains from the checkpoint digest), snapshot
cache (the commit's sequence and digest).

A record is MessagePack `{document: <schema-3 vault document>, removed: [id]}`:
complete changed items (attachments inline in this version), explicit
tombstones, the vault revision and next item ID. Decoding reuses the portable
document validation. A frame on disk is `len: u64 BE ‖ sealed`; its digest is
`BLAKE3(len ‖ sealed)`. A checkpoint's digest is BLAKE3 over a domain label,
its length, nonce and tag only: the AEAD tag, verified before use, already
authenticates every byte under a session-only key, and fresh random nonces mean
no other authentic checkpoint shares that identity, so unlock does not hash a
large checkpoint twice. It is decrypted in place.

The manifest payload is a named MessagePack map: format, schema, vault ID,
epoch, generation, checkpoint length and digest, base sequence/revision,
committed sequence/position/digest, revision, next item ID, the portable
item count and byte total, the attachment byte total, the **storage history**
and the **synced marker** (below), and the **frame tail**: committed frames after the
log's committed length, in the same encoding and chain (at most 16 KiB). It
must satisfy `sequence − base_sequence ≤ 1024` and
`revision − base_revision ≥ sequence − base_sequence` (every frame advances
the revision: a local transaction by exactly one, applied cloud changes to the
sender's revision, which may be further ahead). Replay requires each frame to
raise the revision and never lower the next item ID or an item's revision.

## Commit

1. Take the layout lock (bounded wait, then "another process is saving this
   vault"). Authenticate the manifest with the session's data key and require
   its commit identity `(epoch, generation, sequence, digest)` and revision to
   equal what this session last observed; otherwise fail with a conflict
   ("changed outside this session"). This rejects stale sessions in other
   processes and a manifest replayed during the session.
2. Enforce the portable size limit: item sizes are counted for changed items
   only; the manifest keeps totals.
3. Truncate `<stem>.snapshot` to zero bytes if it holds a snapshot, so it
   never outlives the commit it was cached for. (A sync notices the commit
   from its state token, below.)
4. Either add the frame to the manifest's tail, or, when the tail would exceed
   16 KiB, append the whole tail to the log in one write (truncate the
   uncommitted bytes, write, fsync the log) and empty it; or compact (below).
   A typical commit therefore costs one fsync (the manifest); this matters most
   on Windows, where each flush costs milliseconds.
5. Write the manifest to a private temporary file, fsync, atomically replace
   `<name>.enc`, fsync the directory. Replacement is the commit point.
6. Memory and credentials are adopted after replacement, including when the
   directory fsync fails; that is reported as committed-but-durability-uncertain
   and must not be retried blindly.

Creating a layout writes the checkpoint (and, when converting, the snapshot
cache) before installing the manifest without clobbering, so an interrupted
creation leaves either nothing or the untouched portable snapshot, and the next
unlock retries. Converting re-reads the snapshot under the lock and gives up
with a conflict if another process converted it first; the unlock then opens
what that process stored.

Open reuses the manifest bytes already read to detect the kind, then reads the
checkpoint and the log's committed prefix (not even opening an empty log). It
takes no lock and never writes, so read-only media can unlock: the manifest is
replaced atomically, checkpoints are immutable and the committed prefix is
append-only. If a concurrent compaction removed that generation meanwhile,
open retries once under the writer lock. The next append truncates any torn
log tail.

## Compaction and retention

A commit compacts instead of appending when the log and tail hold 1024 frames or
more than `max(256 KiB, checkpoint/4)` bytes, when the data key changes
(rotation, or a cloud snapshot of a vault rotated elsewhere and unlocked with
its credentials), for complete replacements (cloud apply, full save) and on
request (`pm storage compact`). It writes a new generation's checkpoint and
empty log (each fsynced, installed without clobbering, then the directory
fsynced) before the manifest commit; until then the old generation stays
authoritative. After a durable commit, superseded generations and interrupted
temporary files are unlinked (best effort; retried at the next compaction;
interruption only retains encrypted files).

The frame bound trades unlock time against rewriting: every compaction
rewrites the whole vault, while an unlock replays at most 1024 frames
(the `log_unlock_decode_full_log` storage benchmark). A compaction changes the
generation but keeps the storage history, and with it the synced marker and the
sync base, so cloud deltas continue across it. That includes the edit that
itself triggers an automatic compaction: it is written into the new checkpoint
rather than as a frame, but deltas are derived from item revisions against the
sync base, not from frames, so it and the edits after it still upload as
deltas (`an_edit_that_triggers_the_automatic_compaction_still_uploads_a_delta`).

Unlinking removes old secrets from the active layout but is not secure erasure
on SSDs, copy-on-write filesystems, snapshots or backups. Password history and
trash kept by the application remain current data.

## Strength scores

Password-strength scores (zxcvbn) decide the audit's and the weak list's
*weak* findings. Scoring is most of an audit's cost (about 1.2 s for 10,000
items), and in-memory scores end with the session, so `strength` keeps them
between sessions. It is derived data: it is outside every commit, digest,
revision, size (`item_bytes`, the portable length) and sync state, so writing it
never changes the vault, never uploads and never makes two devices differ. The
file stays inside the storage directory, never enters a portable snapshot,
backup or export, and is never sent anywhere.

- **Bound to the exact password.** Each entry is a 16-byte keyed fingerprint
  of the password (BLAKE3 keyed by `derive_key("password-manager 2026-12 vault
  v3 strength fingerprint v1", subkey)`) and its score, never an item ID. A
  score is only ever used for the password it was computed from, whatever
  path changed the item (edit, history restore, merge, applied cloud change,
  import, trash restore). In memory, an item keeps its cached score only while
  a transaction leaves its password unchanged; merges and applied changes
  score afresh.
- **Versioned.** Every chunk's associated data names the estimator version
  (`ESTIMATOR` in `vault/strength.rs`, pinned by a test to the zxcvbn release in
  `Cargo.lock`) with the vault ID and storage epoch. A chunk for another
  estimator or epoch does not authenticate, so its scores are ignored and
  recomputed. A data-key rotation's collection removes a file of another
  epoch, like the superseded generations; if it was interrupted, the next
  compaction's collection does.
- **Format.** `PMSCORE1` and the 16-byte storage epoch, then chunks: a
  big-endian `u32` length and one sealed object whose plaintext is a run of
  17-byte entries (fingerprint, score). Reading stops at the first chunk that
  does not authenticate (a torn append, another estimator or epoch) and the
  next batch rewrites the file. A score above 4 is treated as absent; nothing
  in the file can make the vault unopenable. A file over 4 MiB is ignored, and
  no write makes one: a rewrite keeps at most as many entries as fit
  (246,719), and an append that would pass the limit rewrites instead. When
  not all fit, the file keeps the scores with the smallest fingerprints, so a
  vault with more distinct passwords keeps the same subset across unlocks, and
  a batch whose new scores all fall outside it writes nothing. An audit whose
  new scores do not fit first drops the scores of passwords no longer in the
  vault, so they never keep live ones out.
- **Written only by an audit or a weak list**, off the vault queue, with what
  it scored in one chunk per batch. Commits score nothing: a password written
  by an add, edit or import, or applied from another device, is scored by the
  next audit or weak list (or by `pm add`'s strength check, in memory only).
  Appends are not synchronized: a lost one only costs a rescore. An audit that
  scores every password it covers (the first after an unlock) rewrites the
  file atomically to the vault's passwords, those of every item of any kind
  and in the trash, once it holds more than twice as many entries plus 256,
  dropping scores of passwords no longer present.
- **Bound to the session.** A write happens only under the layout's writer
  lock, while the session that read the scores is still unlocked (a lock or
  sign-out waits for a write in progress and refuses later ones) and while the
  manifest still exists under the key block that session opened it with. A
  lock, sign-out, deletion, rotation or credential change between scoring and
  writing, here or in another process, leaves the file as it was. A write never
  creates the storage directory.

## Cloud and session lifetime

Sync never needs the portable snapshot to tell whether the vault changed. The
sync checkpoint records a **state token**: BLAKE3 (`derive_key` "password-manager
2026-12 local sync state token v1") of the delta summary (vault ID, revision,
next item ID, every item's ID and revision), the digest of the session's key
block, and the manifest's storage history. The history is a chain over every
commit since the layout was created: each commit sets it to BLAKE3
(`derive_key` "password-manager 2026-12 storage history v1") of the previous
value, the epoch, generation and sequence, and the new chain digest, which
covers a freshly sealed frame or checkpoint. Compaction keeps it, since it
rewrites the same state. Counters alone can repeat with other contents (restore
an older copy of the layout, then edit it); the history never does, and it is
authenticated with the manifest. So the token changes with every committed
change and costs no file read. It identifies the state only to this device;
nothing about it is trusted from the cloud.

`Vault::sync_snapshot` returns the portable snapshot, which only a full upload,
a conflict resolution or a recovery copy needs. `<stem>.snapshot` is read once:
if its sealed cache record authenticates for the current commit and the bytes
read match its digest, they are returned unchanged (also across restarts), so
ciphertext randomization never manufactures a cloud edit. Otherwise the
in-memory state (which equals the authenticated commit) is encoded and
encrypted with a fresh nonce under the session's data key and current key
block, and the cache record is rewritten. Conversion installs the downloaded
bytes, and applying a full cloud chain installs the applied bytes, as the
snapshot. A checkpoint that names that snapshot's digest (a downloaded vault)
stays current: the authenticated cache record vouches for it without a read.

Applying cloud deltas commits one transaction frame holding only the changed
items, like a local edit: nothing is re-encoded, re-encrypted or rewritten
beyond them, and the commit is atomic (until the manifest naming it replaces
the old one, nothing changed). The frame takes the sender's revision. A commit
refuses a state replay would reject (a lowered next item ID, an item ID at or
above it, attachments over the vault limit), so it can never make the vault
unopenable. Like the size accounting, the attachment total is kept in the
manifest and adjusted by the changed items only; replay checks it against the
items it loads.

The **synced marker** in the manifest is the storage history of the newest
synchronized state; the checkpoint and the sealed base record the same
history. Before either is written, `Vault::mark_synced` sets the marker with one
manifest write that adds no frame and leaves the state and its history alone,
or, for applied cloud deltas, the apply commit sets it. It is set only for the
current state or one of the session's own earlier commits (an edit made during
the upload), so the current state descends from it. Ordinary commits and
compaction carry it. A delta is derived only while the marker equals the
base's history: revision counters alone cannot tell a restored older layout
that was edited since from one that went on from the base (a different edit
to an item can repeat its synchronized revision, and a delta would leave it
out). The checkpoint records the marked history too, and a full upload may
replace the cloud copy only while the marker still names it, so a restored
layout, whose older marker names another history, never replaces the cloud
copy: unedited, it downloads it; edited, it reports a conflict whose
resolution keeps both sides (sync-deltas.md). A portable snapshot whose
checkpoint names exactly its bytes at a cloud version (a download) converts
to a layout marked synced from its first commit. `Vault::sync_path` names only where the snapshot, checkpoint and
sync base are kept, and `Vault::committed_file` the manifest, whose stamp a
watcher compares to notice commits.

The cached data key lives in `VaultStore::Log`, owned by the unlocked `Vault`:
it is never persisted, is replaced on rotation, wiped by `Vault::zeroize`, and
dropped with the session on lock or a panic that discards it. While locked, no
snapshot can be materialized; the binding file, remote listings and downloads
work as before, and a left-over `<stem>.snapshot` is only trusted after an
unlocked session authenticates its cache record.

## Threat model

An attacker with write access to the files but not the data key may read,
delete, truncate, reorder, splice, swap or replay individual files. Detected
(open fails closed, or a commit refuses): a modified header or key block (AAD
of the payload and of the wrap), modified or truncated committed frames,
reordered or replayed frames (sequence and chain digest in the AAD), a
checkpoint or log from another generation, epoch or vault (AAD, digest and
identity checks), a manifest from another vault, a forged snapshot cache, and —
within a session — any manifest other than the one it last committed.
Uncommitted trailing bytes are ignored by design. A hostile header cannot make
a client spend more than one supported Argon2 profile, and the process-wide
budget bounds concurrent ones. Availability attacks (deleting files) and
size/timing leakage (frame sizes reveal roughly how much changed) are out of
scope.

Not detectable without an external monotonic anchor: replay of an **entire
earlier layout**, or of an older manifest whose generation files still exist,
after a restart (see SECURITY.md); compaction narrows the window by deleting
old generations. Cloud sync's authenticated revision checks keep rejecting
older snapshots. An older manifest also carries the older key block, so a
replayed layout can bring back a previous password; only a rotation makes
that password useless against current data.

Whoever holds the data key reads the vault regardless of the password: see
*Credential change and data-key rotation*.

## Vaults from earlier releases

Encrypted formats 1 and 2 (the key derived directly from the password, single
files or storage format 1 layouts) are not read: unlocking one fails with a
message pointing here, before any key derivation. To move a vault forward,
unlock it with the earlier release, `pm export` it as portable JSON (or export
from the desktop), then import that file into a new vault with this release
and delete the export. Encrypted backups, cloud snapshots, sync anchors and
Android biometric enrollments from earlier releases do not carry over; enable
sync again and re-enroll biometrics after the import. There is no in-place
conversion command.

## Validation and measurements

Tests: `encryption_tests.rs` (random data keys, wrap and rewrap without data
change, rotation needing the vault's credential, wrong credentials, subkey
independence, every unsupported profile and older format refused before any
Argon2 allocation, the production profile through the budget), `kdf.rs`
(concurrent derivations never exceed the budget; excess and expired waiters are
refused; a panic releases its share), `log_tests.rs` and `persistence.rs`
(replay after every mutation kind, across a tail spill; a property test
against the in-memory model; a fault injected at every write, fsync, rename,
directory-sync and cleanup boundary of embedded and spilled commits,
compaction, rewrap, rotation, conversion and cloud apply, plus abrupt process
exits around a credential change — disk opens as exactly the old or new state
with exactly one credential and the session keeps working; a rewrap leaving
checkpoint and log bytes identical; tampering, truncation, reordering,
cross-vault files; torn tails; stale sessions, replayed manifests and the
writer lock; snapshot equality with the portable format, cache stability and
forgery; backup/restore; deletion; size limits; kept strength scores changing
no size or manifest; a rotation collecting scores of the old epoch),
`strength_tests.rs` (scores recalled after an unlock, kept per batch and never
at write time, bound to the password across every path, other estimators,
epochs, damage and out-of-range scores ignored, pruning that keeps every item
kind and the trash, the size limit, and a lock, sign-out, deletion or rotation
between scoring and writing),
`sync.rs` and
`sync_delta_tests.rs` (the engine over transaction storage; a credential change
travelling as one full snapshot that the other device adopts, then deltas
again; a rotation elsewhere refused without credentials; kept scores never
uploading and applied passwords rescored and kept; an edit that triggers the
automatic compaction still uploading a delta). Benchmarks:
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
arbitrary boundary, which the commit protocol already covers.

- Unlock reads the manifest once; the key-file binding and the open use those
  bytes. Password unlocks run through the KDF budget, which on Android admits
  one 64 MiB derivation at a time.
- Biometric material is the 32-byte data key followed by the 16-byte vault ID,
  carried across JNI only as raw bytes and sealed by the Keystore. Unlock opens
  the vault's own key block with that data key and then checks the vault ID, so
  material survives commits, compaction and credential changes, opens no other
  vault, and becomes stale after a rotation. (The app still asks to re-enroll
  after a credential change made in the app; that is UI policy, not a key
  requirement.)
- Deleting removes the manifest, then the storage directory and snapshot.
  Recovery copies are portable snapshots under the key block they were saved
  with (same data key), converted when unlocked: Android's rekey copies
  (`rekey-recovery-<vault id>-…`), and the `recovery-local-` and
  `recovery-cloud-` copies sync and conflict resolution keep, attributed to a
  vault by their whole file name (`recovery-local-`, `recovery-cloud-` or
  `recovery-credentials-`, the vault ID, a dash and 32 hex digits, random
  except for the apply's copy; a rekey copy has 16 random ones). Each keeps
  the password or key file it was saved under usable, possibly an earlier one, until it is deleted. One action deletes
  all of a vault's recovery copies (`vault::delete_recovery_copies`: Android
  **Delete recovery copies**, desktop Sync settings,
  `pm sync recovery-copies --delete`). Deleting a copy removes its storage
  directory, snapshot and sync checkpoint too, because a converted copy's
  snapshot still carries the old key block, so the old credential would
  otherwise keep unwrapping the data key (`vault::delete_recovery_copy`).
  The steps run in this order: the checkpoint (if it cannot be removed, the
  deletion stops there, so no copy keeps its checkpoint without its storage);
  then the storage directory and snapshot, each attempted even if another
  fails, followed by a directory fsync; then the manifest. A copy with files left keeps its manifest, the
  failure is reported, and a retry finishes it. The copy is attributed by its
  name, so a crash at any step leaves it listed until its manifest is gone.
  Every call ends with another directory fsync before it reports success, even
  one that finds no copy left (a retry after that final fsync failed). So the
  removals are durable whenever success is reported, and a crash never
  persists the manifest's removal without the snapshot's. (`sync_parent`
  syncs the directory on Unix, Android included, and is a no-op elsewhere,
  such as on Windows.)
- A picked document is one file. A manifest picked for import is refused;
  backups and cloud downloads restore as new layouts.

Tests: `crates/pm-core/src/vault/mobile_storage_tests.rs` (every unlock route,
biometric material across rewraps, foreign vaults and rotation, snapshot export
and import, tampering and truncation, stale sessions, a storage fault at every
boundary of embedded, spilled and compacting saves, rekey and deletion).

## Follow-up

- Attachments as immutable encrypted blobs under the reserved `attachment
  blob` subkey, referenced by `(id, size, digest)` with lazy decryption, so
  edits to an item with attachments do not rewrite them, plus garbage
  collection; this version stores them inline in records.
- A sync revision that uses the reserved `sync-write v1` subkey so the server
  can check write authorization without reading data.
- Data-key rotation from the desktop and Android UI (CLI only for now).
- Parallel chunked checkpoint encoding for very large vaults.
