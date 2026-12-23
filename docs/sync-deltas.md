# Encrypted delta sync (chain format 1)

Before this format every sync uploaded and downloaded the whole encrypted
portable snapshot: a one-item edit on a 10,000-item vault moved the entire
vault (megabytes) each way and made the server fsync it. Delta sync uploads
only the changed items as a small end-to-end encrypted record that the server
stores opaquely and chains after the last full snapshot. Implementation:
`crates/pm-core/src/vault/sync_delta.rs` (records, chain verification, local sync base),
`crates/pm-core/src/cloud.rs` and `crates/pm-core/src/cloud/engine.rs` (transport and state machine),
`sync-server/delta_store.go` (storage).

## Model

The cloud copy of a vault is a **chain**: one full encrypted snapshot (the
*anchor*, unchanged portable format) followed by at most 64 **delta records**.
The cloud version (ETag) names the newest record. Applying every delta, in
order, to the anchor yields the current state.

A client never derives a delta from ciphertext. Each device keeps a small
encrypted **sync base** next to the vault (`<stem>.sync-base`) describing the
state it last synchronized: its chain position (anchor digest, last record
digest, sequence, accumulated delta bytes), revision, next item ID, and the
`(item ID, item revision)` list of that state. A local change is the
difference between the current state and that list: items whose revision
differs or that are new are sent whole, missing IDs are sent as deletions.
Every transaction that changes an item advances that item's revision
(`Vault::transaction`), merges advance it past both sides, and after a
credential change or data-key rotation the base names another key block than
the session's (and a rotation's base no longer opens), so it yields no delta. Any state that was not produced
by those paths since the base (a resolved conflict, a restored file, an
external replacement) no longer matches the binding the base names, and the
client uploads a full snapshot instead. The base also records the local
storage history of its state, and a delta is derived only while the
manifest's synced marker names it, that is, while the local state descends
from the base's (storage-log.md, *Cloud and session lifetime*): a restored
older layout can repeat item revisions with other contents.

The checkpoint names the same history once storage recorded it as synced,
so this holds without a base too, and a changed vault uploads (a delta or a
full snapshot that may replace the cloud copy) only with proof that it
descends from the checkpoint's state:

- storage still records the checkpoint's history as synced (the vault went
  on from it), or
- the vault is exactly the state whose history the checkpoint names: a
  conflict resolution records its merge this way, without marking it
  synced, so its follow-up upload may replace the reviewed version but a
  later edit or a restored layout may not, or
- the checkpoint names no cloud version, so the upload can only create the
  cloud vault.

Anything else uploads nothing and downloads the full cloud copy instead:

- A restored older layout, unchanged since that older synchronized state
  (storage's marker is its own history), holds nothing the cloud lacks and
  takes the cloud copy like an unchanged vault.
- Any other state (a restored layout edited since, a backup that already
  held unsynchronized edits, or a checkpoint whose history is missing,
  null or malformed) is compared with the cloud copy as with a concurrent
  edit. A cloud copy byte-for-byte equal to the vault's cached snapshot is
  recorded as synchronized; otherwise it reports a conflict, whose
  resolution keeps both sides as `recovery-local-` and `recovery-cloud-`
  copies.

The checkpoint is plain JSON and not authenticated. Damaging or removing its
history therefore cannot cause a replacement, only a comparison, and a
needless conflict at worst. Histories are recorded wherever the state is
known to be the cloud's: after every upload, download or applied delta that
storage could mark; when a download converts to transaction storage on its
first unlock (the checkpoint names exactly the downloaded bytes, so the new
layout is marked synced from its first commit and the checkpoint then names
its history); and when an unchanged vault finds the cloud still at its
version. A checkpoint left without one (the session ended before the
upload's checkpoint was saved, or storage could not mark it) compares on the
next changed sync. So does a crash between the marker and the checkpoint.

Every local vault is transaction storage ([storage-log.md](storage-log.md));
the anchor is its materialized portable snapshot. The `.sync.json` checkpoint
records the local state it synchronized as a **state token** (the summary
below, the key block and the authenticated storage history of the commit;
storage-log.md, *Cloud and session lifetime*), or
the digest of the cached snapshot that holds it after a download. Telling
whether the vault changed therefore reads no vault data, a delta upload
encodes only the changed items, and an applied delta commits one transaction
holding only them. The portable snapshot is materialized only for a full
upload, a conflict resolution or a recovery copy.

## Delta record

```
"PMSD" ‖ format = 2 ‖ 0 0 0 ‖ vault_id[16] ‖ seq: u32 BE ‖ anchor[32] ‖ prev[32]
‖ nonce[24] ‖ XChaCha20-Poly1305(plaintext) ‖ tag[16]
plaintext = base_revision: u64 BE ‖ summary[32] ‖ record
```

- The cleartext header (92 bytes) is the AEAD associated data.
- Key: the vault data key's `sync delta` subkey,
  `BLAKE3-derive_key("password-manager 2026-12 vault v3 sync delta v1",
  data_key ‖ vault_id)` ([storage-log.md](storage-log.md), *Keys*). The server
  never has the data key. A credential change keeps it, so existing records
  stay readable; the device that changed the credential uploads one full
  snapshot (its sync base records `BLAKE3(key block)` of the last upload,
  in its key derivation and associated data, so a base naming another key
  block is never used for a delta), which carries the new key block to the
  other devices, and deltas resume from there. A data-key rotation starts a new chain that only
  the vault's credentials open. Format 1 records (a key derived from the
  password) are refused.
- `anchor` is BLAKE3 of the anchor snapshot's ciphertext. `prev` is the anchor for `seq = 1`, then
  BLAKE3 of the previous complete delta record.
- `record` is the transaction-storage record encoding (#85,
  `{document, removed}`) in its portable form: complete changed items with
  the new revision and next item ID, plus explicit deletions. Attachments are
  inline (`{name, added, data}`), read from the sender's local blobs, so an
  edited item with a 5 MiB attachment still sends 5 MiB; the receiver stores
  the content as its own blobs and rewrites none it already has
  ([storage-log.md](storage-log.md), *Attachment blobs*). Sending only
  missing blobs is the next protocol revision. Decoding reuses the vault
  document validation.
- `summary` is BLAKE3 over the resulting state's vault ID, revision, next item
  ID and sorted `(item ID, item revision)` list. A receiver recomputes it after
  applying the record, so a delta that does not reproduce the sender's state
  (a derivation bug, a base mismatch) is rejected rather than silently
  diverging.

A receiver accepts a record only if the AEAD verifies, `vault_id`, `anchor`,
`prev` and `seq` continue its own position exactly, `base_revision` equals its
current revision, the new revision is larger, deletions name existing items,
no item revision moves backward, and the summary matches.

## Protocol (capability `chain-v1`)

| Request | Response |
|---|---|
| `GET /v1/vaults/{id}` + `PM-Sync-Accept: chain-v1` + `If-None-Match: "v"` | `304` if `v` is current; otherwise a chain body (`PM-Sync-Format: chain-v1`): only the records after `v` when `v` is in the current chain, else the anchor and every delta. Without `PM-Sync-Accept`, `400` |
| `HEAD /v1/vaults/{id}` | The current version (`ETag`) and its anchor snapshot's size |
| `PUT /v1/vaults/{id}/delta` + `If-Match: "v"` | Appends one record after `v` (compare-and-swap) or `412`; `409` when a full snapshot is required |
| `PUT /v1/vaults/{id}` (full snapshot) | Starts a new chain |
| `GET /v1/health` | `"features": "chain-v1"` |

Chain body: `"PMC1"`, then per record `kind (1 snapshot, 2 delta) ‖ version[16] ‖
length: u64 BE ‖ bytes`, anchor first. A snapshot record must pass the
vault-file header check and a delta record the delta check, so neither can be
read as the other.

Clients choose a full snapshot instead of a delta when they have no valid sync
base, when the delta would exceed a quarter of the snapshot, when the chain
already has 32 records or its deltas exceed half of the anchor, or when the
server answers `409`. The server refuses a delta (`409`) past 64 records or
when the chain's deltas would exceed the anchor's size. Every full snapshot
starts a new chain, so chains stay short and a new device downloads at most
twice the snapshot size.

## Downloads, gaps and conflicts

- A device whose base is missing, unreadable, or not at the position the
  server's records continue from treats the chain as a gap and downloads the
  full chain (anchor plus deltas), verifies it from the anchor and applies it
  with today's revision checks.
- A new device installs the anchor snapshot (with the anchor's version) and
  applies the remaining deltas on its first sync.
- Conflict review and resolution reconstruct the cloud state from the full
  chain on the unlocked device, re-encrypt it as a portable snapshot and reuse
  the existing comparison, merge and recovery-copy code. The review token binds
  the exact downloaded records.
- After a merge the next upload is a full snapshot (the merged state is not a
  revision difference of the cloud base).

## Server storage (layout v3)

`vaults/<id>/<version>.delta` holds `PMD1 ‖ SHA-256(domain ‖ version ‖ prev ‖
anchor ‖ seq ‖ total ‖ length)[:16] ‖ prev[16] ‖ anchor version[16] ‖ seq: u32
BE ‖ total: u64 BE` (64 bytes; `total` is the chain's delta bytes so far) and
the opaque client record. `head.json` remains a symbolic link,
now to a `.vault` or `.delta` record; the chain is found by following `prev`
links (at most 64) to the anchor. A delta commit stages and fsyncs the record,
renames it into the vault directory, replaces the head link and fsyncs the
directory before acknowledging, exactly as #73 commits snapshots. Retention
keeps `--keep` snapshots; deltas whose anchor was pruned are removed with it.

## Security analysis

Threat model: a malicious or compromised sync server, a network attacker
(TLS is required off-loopback), and stale devices.

- **Confidentiality.** Records are encrypted end to end under a subkey of the
  vault data key, which never leaves the clients. The server sees vault ID,
  record sizes, sequence numbers and the two chain digests, which reveal
  nothing beyond what the ciphertext sizes and version history already
  showed. Revisions and the state summary are inside the ciphertext.
- **Integrity, reordering, dropping, splicing, replay.** Every byte is
  authenticated; `vault_id`, `seq`, `anchor` and `prev` are associated data,
  so a record from another vault, another chain, another position or with a
  different predecessor fails verification. A dropped record breaks the
  `prev` link, a reordered or replayed one breaks `seq`/`prev`, a spliced one
  breaks `anchor`. Detection makes the client fall back to the full chain; a
  full chain that still does not verify is reported as a sync error and
  nothing is applied.
- **Rollback/freshness.** As before, the server can always claim that nothing
  changed, but anything it does serve must advance the authenticated vault
  revision: delta records must strictly increase it from the receiver's own
  revision, and a full chain is applied only if its final revision is newer
  than the local one (or equal and equivalent), with the same error and
  conflict-review flow as a rolled-back snapshot.
- **Stale devices.** A device that was offline either continues its chain
  exactly or downloads the full chain; its own local edits are uploaded only
  with compare-and-swap on the version it synchronized, and otherwise go
  through the unchanged conflict review.
- **Divergence.** The summary check means a receiver never accepts a state that
  differs (in items or item revisions) from the sender's.
- **Local files.** The sync base is sealed under the data key's `sync base`
  subkey (it holds item IDs and revisions only), names the checkpoint it
  belongs to, and records the key block the cloud held at that checkpoint,
  so it is used for deltas only under that key block. It has no say in which
  credentials a merge keeps: the key block's authenticated credential
  generation decides that ([storage-log.md](storage-log.md)).
  It is written atomically before that checkpoint, so it never names a
  checkpoint that was not saved; a lost or stale base only costs a full
  upload or download. Applying downloaded deltas requires the local state to
  be unchanged since the sync looked at it (the same state token and
  checkpoint, checked under the vault owner), and commits like a local edit:
  atomically, and only a state replay accepts.
- **Limitations.** Record sizes reveal roughly how much changed (as
  transaction storage does locally). A server can withhold deltas (equivalent
  to withholding a newer snapshot today).
