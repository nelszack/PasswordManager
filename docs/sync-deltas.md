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
(`Vault::transaction`), merges advance it past both sides, and a rekey changes
the key, which makes the old base unreadable. Any state that was not produced
by those paths since the base (a resolved conflict, a restored file, an
external replacement) no longer matches the binding the base names, and the
client uploads a full snapshot instead.

This works for single-file vaults and transaction-storage vaults alike; the
on-disk vault formats are unchanged.

## Delta record

```
"PMSD" ‖ format = 1 ‖ 0 0 0 ‖ vault_id[16] ‖ seq: u32 BE ‖ anchor[32] ‖ prev[32]
‖ nonce[24] ‖ XChaCha20-Poly1305(plaintext) ‖ tag[16]
plaintext = base_revision: u64 BE ‖ summary[32] ‖ record
```

- The cleartext header (92 bytes) is the AEAD associated data.
- Key: `BLAKE3-derive_key("password-manager 2026-12 sync delta v1",
  K ‖ vault_id ‖ kdf_salt)`, where K is the vault's cached session key. The
  server never has K; a password change changes K and the salt.
- `anchor` is BLAKE3 of the anchor snapshot's ciphertext (the same digest the
  `.sync.json` checkpoint records). `prev` is the anchor for `seq = 1`, then
  BLAKE3 of the previous complete delta record.
- `record` is the transaction-storage record encoding (#85,
  `{document, removed}`): complete changed items with the new revision and
  next item ID, plus explicit deletions. Decoding reuses the vault document
  validation.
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

| Request | Server with chain-v1 | Older server |
|---|---|---|
| `GET /v1/vaults/{id}` + `PM-Sync-Accept: chain-v1` + `If-None-Match: "v"` | `304` if `v` is current; otherwise a chain body (`PM-Sync-Format: chain-v1`): only the records after `v` when `v` is in the current chain, else the anchor and every delta | Ignores the header: `304` or the full snapshot |
| `PUT /v1/vaults/{id}/delta` + `If-Match: "v"` | Appends one record after `v` (compare-and-swap) or `412`; `409` when a full snapshot is required | `404` (unknown path): the client uploads a full snapshot |
| `PUT /v1/vaults/{id}` (full snapshot) | Starts a new chain | Unchanged |
| `GET /v1/health` | `"features": "chain-v1"` | No features |

Chain body: `"PMC1"`, then per record `kind (1 snapshot, 2 delta) ‖ version[16] ‖
length: u64 BE ‖ bytes`, anchor first. The client checks the response's
format header before parsing, so a body from an older server is always read as
a plain snapshot and a delta is never parsed as one (its magic also fails the
vault-file header check).

Clients choose a full snapshot instead of a delta when they have no valid sync
base, when the delta would exceed a quarter of the snapshot, when the chain
already has 32 records or its deltas exceed half of the anchor, or when the
server answers `409`. The server refuses a delta (`409`) past 64 records, when
the chain's deltas would exceed the anchor's size, or while an older client is
using the vault (below). Every full snapshot starts a new chain, so chains
stay short and a new device downloads at most twice the snapshot size.

## Older clients

Older clients never send `PM-Sync-Accept`, so the server never sends them a
chain. When an older client reads a vault (`GET`), the server marks the vault
(`legacy-reader`, refreshed on each such read) and for the next 7 days refuses
deltas for it, so new clients upload full snapshots that the old client reads
as today. If a delta was already the current version, the old client receives
`503` with `Retry-After` (never a delta), and new clients see
`PM-Sync-Snapshot: wanted` and publish a full snapshot of the current state on
their next sync. Old clients can still upload full snapshots onto any version
they know (compare-and-swap as today).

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

Older server binaries read `head.json` through the link, find binary data
instead of JSON, and refuse the vault; they never misread it.
`pm-sync --rollback-storage` refuses to convert a vault whose current version
is a delta (and marks it so the next new client publishes a full snapshot);
rerun it after that vault has synced once. It removes delta records of vaults
whose current version is a snapshot.

## Security analysis

Threat model: a malicious or compromised sync server, a network attacker
(TLS is required off-loopback), and stale devices.

- **Confidentiality.** Records are encrypted end to end under a key derived
  from the vault key, which never leaves the clients. The server sees vault ID,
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
- **Local files.** The sync base is sealed under a vault-derived key (it
  holds item IDs and revisions only) and names the checkpoint it belongs to.
  It is written atomically before that checkpoint, so it never names a
  checkpoint that was not saved; a lost or stale base only costs a full
  upload or download. Applying downloaded deltas requires the local file to
  be unchanged since the sync read it: the same file identity, size and times
  (every vault write replaces the file), or else the same content digest.
- **Limitations.** Record sizes reveal roughly how much changed (as
  transaction storage does locally). A server can withhold deltas (equivalent
  to withholding a newer snapshot today).
