# Encrypted sync, protocol 2 (`sync-v2`)

The cloud copy of a vault is a short **chain**: one full encrypted snapshot
(the *anchor*) and at most 2,048 encrypted **delta records**, each holding only
the items that changed. Protocol 2 makes every record content-addressed,
proves knowledge of the vault key on every write, waits on the vault instead
of polling, pads every record to a size bucket, builds deltas from item
revisions and moves attachments as blobs that travel at most once.

Implementation: `crates/pm-core/src/vault/sync_delta.rs` (records, chain
verification, local sync base), `crates/pm-core/src/cloud.rs` and
`crates/pm-core/src/cloud/engine.rs` (transport and state machine),
`crates/pm-service/src/server/cloud.rs` (automatic sync loop),
`sync-server/records.go` and `sync-server/blobs.go` (storage).

Protocol 2 is not compatible with protocol 1 clients, servers or server
storage; see [cloud-sync-admin.md](cloud-sync-admin.md#upgrading-to-sync-protocol-2).

## Versions

A record's **version** is the lowercase hex SHA-256 of its exact bytes. The
server stores the client's bytes unchanged as `<version>.vault` or
`<version>.delta`; nothing is wrapped or renumbered. So:

- `ETag`, `If-Match` and `If-None-Match` carry versions (64 hex digits).
- A client checks that an upload's acknowledgement names the digest of what
  it sent, and that every record of a downloaded chain hashes to the version
  the chain body gives it.
- Delta headers name their anchor and predecessor by version, so client and
  server check the same links.
- The server rehashes a vault's records when it loads them, so a file that
  changed on disk is detected.

## Write key

Every write (snapshot, delta or blob) carries `PM-Write-Key: <hex>`, the
vault's **write key**: the data key's reserved `sync-write v1` subkey,
`BLAKE3-derive_key("password-manager 2026-12 vault v3 sync-write v1",
data_key ‖ vault_id)` ([storage-log.md](storage-log.md), *Keys*). The server
stores only its SHA-256, in the vault's `head` file, set by the first upload.
It compares every later write with a constant-time comparison and answers
`403` on a mismatch. Device tokens still authenticate the device. The write
key additionally proves that the writer holds this vault's data key, so a
device token on its own can no longer overwrite or append to a vault: a
stolen token, or another vault re-created under the same ID.

A password or external-key change keeps the data key, so it keeps the write
key. A **data-key rotation** (`pm storage rotate-key`) changes it.

**Write-key history.** The vault itself keeps the write keys of its earlier
data keys, newest first and at most 16, inside its encrypted storage manifest
([storage-log.md](storage-log.md)). Any commit that changes the data key (a
rotation, or adopting a cloud copy rotated elsewhere) adds the previous key in
the same atomic manifest replacement. So a committed rotation always keeps the
key the server may still hold, and a rotation whose previous key cannot be
derived fails instead of committing. Nothing about the write key lives in sync
caches.

No key is ever evicted, since the server may hold any key in the history. A
data-key change that would keep a 17th key is refused ("synchronize it before
rotating again") until a sync confirms an installed key, after which the next
commit prunes the older ones. The confirmation is the checkpoint's durable
`write_key`, which a rotation reads, so it holds in a session opened after
that sync. Only a vault with no checkpoint at all restarts its history at
each rotation; a checkpoint that cannot be read refuses the rotation.

**Which key an upload presents.** The checkpoint records the ID of the key
the server last confirmed holding (`write_key`, below). An upload presents
that key if the vault keeps it, else the current one. A key other than the
current one goes only with a full snapshot under the current data key. That
snapshot sends `PM-Write-Key: <held>` and `PM-New-Write-Key: <current>`, and
the server checks the held key and swaps the hash in the same atomic rename
of `head` that commits the snapshot. `PM-New-Write-Key` is accepted only on a
full snapshot of an existing vault.

- The server names the installed key in every reply about a vault (upload,
  `403`, `HEAD`, `GET`, `304`) as `PM-Write-Key-Id`: the first 8 bytes, in
  hex, of the SHA-256 of the stored hash. This reveals nothing usable about a
  256-bit key.
- A `403` that names another key the vault keeps is retried once with that
  key. This covers several rotations on one device with an upload in
  flight, and a lost reply whose upload is no longer the cloud head.
- After a committed upload, the installed key is the current key of the
  data key the upload was prepared under. The checkpoint records its ID, and
  the vault's next commit drops every older key. A server restored from a
  backup older than that needs an administrator (see *Limitations*).
- The upload's keys and its bytes come from the same data key. The keys are
  derived under the vault owner, and if the session's key block is no
  longer the read snapshot's (a rotation between reading and preparing), the
  sync starts over from a fresh read, at most three times. Content changes
  under the same data key only drop the sync base, as before.

**Lost replies.** Before each upload, the checkpoint durably records it as
pending (`pending`: the record's version, the local digest it carries and the
key it installs; at most 8). Versions are content digests, so when a later
conditional upload gets `412` and the cloud head is a pending version, the
head is this device's own commit whose reply was lost. The checkpoint and
the installed key move to it, and the sync starts over from there, with no
comparison. That matters after a rotation, because the session's next data
key can no longer open the lost upload. Any other head is a concurrent change
as usual (compared, never overwritten).

- Only attempts without a reply stay pending: a network error, a timeout, a
  `5xx` (the server's outcome may be uncertain) or an unreadable
  acknowledgement. Any other reply (`412`, `403`, `409`, `424`, another
  `4xx`) stored nothing and settles the attempt that added the record at
  once; an earlier unanswered attempt with the same bytes stays pending.
- No record is dropped to make room. With 8 pending, the next sync first
  downloads the head in full: a pending version is adopted as above. Any
  other head settles them all. Either none committed, or another device
  wrote after one that did; that head is then an ordinary concurrent change
  (compared, with a comparison copy if this data key cannot open it), and
  the records hold no key, so forgetting them loses nothing.
- **The fence.** A full download (`GET` without `If-None-Match`) is a fence
  for the same device's earlier uploads to that vault, so its answer is
  final for every attempt the client abandoned before sending it (the
  client ends each attempt before the next request). The server records
  the download's start for that device and vault, then reads the state it
  serves under the vault's commit lock, after any commit in progress (also
  when the vault does not exist yet: a first commit in progress ends
  first). An upload checks under the same lock, before committing, that
  its client is still connected and that it arrived after that device's
  last fence; otherwise it is refused with `503` and stores nothing. Only
  uploads in flight can be fenced, so the server keeps fence state per
  vault and device only while that device has uploads to that vault in
  flight (bounded by its transfer admission); a download with none records
  nothing. A full download is a transfer from the start: it is admitted
  before it waits for a commit, also for a vault that does not exist yet.
- Pending records are cleared by every confirmed commit, download or
  resolution.
- The checkpoint is replaced without a compare-and-swap: engine operations
  on one vault are serialized, and every later step still checks the
  checkpoint against the one it saved.

A device that still holds the previous data key can no longer write, and
reports that the vault was rotated elsewhere. A `403` that names no key the
vault keeps is a stuck error (`WRITE_REFUSED`) on the version the device last
synchronized. It is retried only after a change. If the cloud moved on, the
client compares the copies as for any concurrent change.

**Creating a vault** registers its write key, so the server accepts a first
upload only from a device holding a creation permit from its administrator
([cloud-sync-admin.md](cloud-sync-admin.md)). Otherwise any device token that
knows a vault ID could claim it first and lock the owner out. A refused first
upload reports the missing permit.

### No read key

Reads are not gated by a vault key, only by the device token. A read key
would have to come from the data key. A new device downloads the vault
precisely to obtain the data key: it opens the key block of the downloaded
snapshot with the password or external key. So it could not present a read
key on its first download, and the server would need a second, credential-
derived secret. That secret could be brute-forced offline from its stored
hash, which weakens the password. Everything a device token can read is
end-to-end encrypted and authenticated, so a read key would hide only
ciphertext sizes and timing that the server already sees.

## Padding

Snapshots and deltas are padded **inside** the AEAD:
`plaintext ‖ 0x80 ‖ 0x00…`, so the whole record (header, nonce, ciphertext
and tag) lands on a size bucket. Readers strip the padding after
authentication and reject a plaintext whose last non-zero byte is not
`0x80`.

Buckets: a floor of 64 KiB for snapshots and 1 KiB for deltas. Above the
floor there are four equal steps per power of two (`step = 2^(⌊log2 n⌋-2)`,
size rounded up to a multiple of `step`). Snapshots are capped at the vault
size limit, which padding never counts against.

Overhead: below the floor a record costs the floor (a 1-item delta is 1024
bytes, any vault under 64 KiB is 64 KiB). Above it the overhead is under 25%
(less than one step), about 9.5% on average for uniformly distributed sizes.
Examples: a 200,000-byte snapshot becomes 229,376 bytes, 1.5 MB becomes
1,572,864 bytes, and 8 MB becomes 8,388,608 bytes. Sizes inside one bucket
are indistinguishable to the server, so it learns the number of edits but
far less about how much each one changed.

Transaction storage, blobs and the local sync base are not padded: they
never leave the device, and blob sizes are bucketed by the attachment limit
instead.

## Delta record

```
"PMSD" ‖ format = 3 ‖ 0 0 0 ‖ vault_id[16] ‖ seq: u32 BE ‖ anchor[32] ‖ prev[32]
‖ blob count: u16 BE ‖ blob IDs[32 each]
‖ nonce[24] ‖ XChaCha20-Poly1305(padded plaintext) ‖ tag[16]
plaintext = base_revision: u64 BE ‖ summary[32] ‖ record
```

- The cleartext header (94 bytes plus 32 per blob) is the AEAD's associated
  data. `anchor` is the anchor snapshot's version. `prev` is the anchor for
  `seq = 1`, then the previous delta's version. The blob list names every
  attachment blob the changed items reference (at most 1024). The server
  checks the list but cannot read it as anything other than opaque IDs.
- Key: the data key's `sync delta` subkey ([storage-log.md](storage-log.md),
  *Keys*). The server never holds the data key.
- `record` is the transaction-storage record (`{document, removed}`) with
  attachments as **stored references** (blob ID and size), not content.
  Decoding reuses the vault document validation. A receiver checks that the
  references match the header's blob list.
- `summary` is BLAKE3 over the resulting state's vault ID, revision, next
  item ID and sorted `(item ID, item revision)` list. A receiver recomputes
  it after applying the record.

A receiver accepts a record only if:

- the AEAD verifies and `vault_id`, `anchor`, `prev` and `seq` continue its
  own position exactly;
- `base_revision` equals its revision and the new revision is larger;
- deletions name existing items and no item revision moves backward;
- the summary matches.

## Incremental sync

Each device keeps an encrypted **sync base** next to the vault
(`<stem>.sync-base`) for the checkpoint `(version, digest)` it last
synchronized. It records the chain position (anchor, last version, sequence,
accumulated delta bytes and anchor size), the revision, the next item ID,
the **revision of every item** of that state (ascending IDs, two varints per
item: the ID step and the revision, about 2–4 bytes an item) and that
state's authenticated **storage history** ([storage-log.md](storage-log.md),
*Cloud and session lifetime*). A delta is derived only while the manifest's
synced marker names the base's history, that is, while the local state
descends from the base's: a restored older layout can repeat item revisions
with other contents. A delta is applied only onto exactly the base's state
(the storage history is the base's).

To upload, the client compares the vault's items with the base's list. An
item whose revision differs, or that the base did not hold, goes into the
delta whole; a base item that no longer exists is a deletion. Item
revisions only grow and item IDs are never reused, so this is exactly what
changed. It does not depend on how storage recorded the changes: a
compaction, which rewrites the transaction log into a new checkpoint, still
leaves the next upload a delta. The client uploads a full snapshot instead
when:

- it has no usable base;
- the padded delta would exceed a quarter of the anchor, or 16 MiB, the
  largest delta the server accepts;
- the chain already holds 1,024 records, or its deltas would exceed half of
  the anchor;
- the server answers `409`.

The byte rules decide for most vaults: deltas are padded to at least 1 KiB,
so a chain reaches 1,024 records only when its anchor exceeds 2 MiB. Either
way a device that downloads the whole chain receives at most one and a half
times the anchor, and a delta never costs more than a quarter of a full
upload.

The server refuses a delta (`409`) past 2,048 records, or when the chain's
deltas would exceed the anchor's size.

The base also records the digest of the key block the cloud held at its
checkpoint, which is authenticated: it is part of the sealing key's
derivation and of the associated data. Only a base naming the session's own
key block is a delta base. The base has no say in which credentials a merge
keeps: the key block's authenticated credential generation decides that
([storage-log.md](storage-log.md)). The base is sealed under the data key's
`sync base` subkey and saved together with the checkpoint it names
(*Flushes and crashes*); a base whose version or digest is not the
checkpoint's is ignored:

- It is sealed only under the key block of the snapshot that was actually
  uploaded or applied. An upload that finishes after the session changed
  credentials keeps its checkpoint but no base, so the next upload is a full
  snapshot with the new key block.
- A lost or stale base only costs a full upload or download.

## Lineage: when a vault may replace the cloud copy

The `.sync.json` checkpoint records the local state it synchronized as a
**state token** (the delta summary, the key block and the authenticated
storage history of the commit; storage-log.md, *Cloud and session
lifetime*), or, after a download, as the version of the snapshot the
download installed, which the authenticated snapshot cache also records.
Telling whether the vault changed therefore reads no vault data and never
hashes the snapshot: an unchanged vault or a delta upload never builds the
portable snapshot. It is materialized (and hashed once, for its version)
only for a full upload, a conflict resolution, a recovery copy or a mobile
snapshot.

The checkpoint also names the storage history of the synchronized state
(`history`) once storage recorded it as synced. A changed vault uploads (a
delta, or a full snapshot that may replace the cloud copy) only with proof
that it descends from the checkpoint's state:

- storage still records the checkpoint's history as synced (the vault went
  on from it), or
- the vault is exactly the state whose history the checkpoint names: a
  conflict resolution records its merge this way, without marking it
  synced, so its follow-up upload may replace the reviewed version but a
  later edit or a restored layout may not, or
- the checkpoint names no cloud version, so the upload can only create the
  cloud vault (`If-None-Match: *`).

Every full snapshot that may replace the cloud copy is conditional on the
checkpoint's version (`If-Match`). Anything else uploads nothing and
downloads the full cloud copy instead (a fence, *Lost replies*):

- A restored older layout, unchanged since that older synchronized state
  (storage's marker is its own history), holds nothing the cloud lacks and
  takes the cloud copy like an unchanged vault.
- Any other state (a restored layout edited since, a backup that already
  held unsynchronized edits, or a checkpoint whose history is missing, null
  or malformed) is compared with the cloud copy as with a concurrent edit.
  A cloud head that is one of this device's pending uploads is adopted as
  usual. A cloud copy byte-for-byte equal to the vault's cached snapshot is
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
version (`304`). A checkpoint left without one (the session ended before
the upload's checkpoint was saved, or storage could not mark it) compares on
the next changed sync. A crash between the marker and the checkpoint is
covered in *Flushes and crashes*.

## Attachment blobs

Snapshots **embed** attachment content; deltas **reference** blobs.

- Snapshots stay self-contained. A new device installs one, and so do
  recovery copies, conflict review, offline conversion and backups, without
  extra requests or a server that still holds the right blobs. Snapshots are
  rare (the first upload, credential changes, conflict resolutions, chain
  compaction), so embedding costs little.
- Deltas are per edit: an edit next to a 5 MiB attachment sends about 1 KiB,
  not 5 MiB.

Blobs are the sealed local blob files ([storage-log.md](storage-log.md),
*Attachment blobs*): `PMBLOB\0\x01 ‖ nonce ‖ ciphertext ‖ tag`, 48 bytes of
overhead. Each is named by its keyed content ID. The server stores them per
vault as opaque files and serves them to that vault only.

- **Upload.** The client sends the delta. If the server lacks blobs that the
  header declares, it answers `424` with `{"missing": [ids]}` and stores
  nothing. The client uploads exactly those blobs (`PUT
  /v1/vaults/{id}/blobs/{blob}`, write key required) and sends the delta
  again, once.
- **Full attachment storage.** A blob past the vault's attachment storage
  (128 MiB) is refused with `409`. The client then uploads the change as a
  conditional full snapshot (attachments inline), which supersedes the
  deltas that filled the store. Their blobs go once their upload grace (one
  hour, by the server's wall clock and the files' modification times) ends;
  until then, a later delta that needs a new blob may fall back to a snapshot
  again. A clock jump shortens or extends the grace.
- **Download.** Before applying records, the client asks its own blob store
  which declared IDs it lacks, downloads only those (`GET …/blobs/{blob}`)
  and imports them. Each one is verified against its ID under the data key,
  and the commit that applies the records then references them.

## Protocol

| Request | Response |
|---|---|
| `GET /v1/vaults/{id}` + `PM-Sync-Accept: sync-v2` [+ `If-None-Match: "v"`] [+ `Prefer: wait=N`] | `304` if `v` is current (after waiting up to `N` ≤ 270 s for a change, with `Preference-Applied`); otherwise a chain body (`PM-Sync-Format: sync-v2`): only the records after `v` when `v` is in the current chain, else the anchor and every delta. Without `If-None-Match`, it is a fence for the device's earlier uploads (*Lost replies*). Without `PM-Sync-Accept`, `400` |
| `HEAD /v1/vaults/{id}` | The current version (`ETag`) and its anchor snapshot's size |
| `PUT /v1/vaults/{id}/delta` + `If-Match: "v"` + `PM-Write-Key` | Appends one record after `v`. `412` if `v` is not current, `403` for a wrong key, `409` when a snapshot is required, `424` for missing blobs |
| `PUT /v1/vaults/{id}` + `If-Match: "v"` or `If-None-Match: *` + `PM-Write-Key` [+ `PM-New-Write-Key`] | A full snapshot, which starts a new chain |
| `PUT /v1/vaults/{id}/blobs/{blob}` + `PM-Write-Key` | Stores one blob (`204`); `409` when the vault's attachment storage is full (upload a full snapshot) |
| `GET /v1/vaults/{id}/blobs/{blob}` | One blob of this vault |
| `GET /v1/health`, `pm-sync-server --version` | `"protocol": 2`, `"features": "sync-v2"` |

Chain body: `"PMC2"`, then per record `kind (1 snapshot, 2 delta) ‖
version[32] ‖ length: u64 BE ‖ bytes`, anchor first; the last version is the
`ETag`.

### Waiting downloads

`/v1/events` is gone. Automatic sync holds one waiting download per armed
vault: `GET` with `If-None-Match: "<synchronized version>"` and `Prefer:
wait=270`. The server answers `304` when the wait ends without a change.
Otherwise it answers `200` with the records after that version as soon as
the vault changes. The desktop applies those records directly instead of
downloading them again.

- **Deadlines.** The wait (270 s, `maxWait`) is longer than the server's
  ordinary 60 s request deadline, so the server extends the read and write
  deadlines of a waiting request for the wait and restores an ordinary one
  for the reply. Every other request keeps its own. The client allows for
  the wait on that request only (the wait plus 35 s for the reply). A
  pm-core test checks that the client asks for the server's `maxWait`.
- **Dead connections.** Waiting downloads use their own connection pool
  with TCP keepalive (15 s idle, then 3 probes 10 s apart, and
  `TCP_USER_TIMEOUT` on Linux and Android), so a connection that died
  without a close (sleep, a network change, a NAT timeout) fails within
  about 45 s, not at the end of the wait. Keepalive probes are TCP packets
  on that idle connection, not requests. After a suspend and resume, which
  the client detects from the wall clock moving ahead of the monotonic
  clock, the wait starts again at once. The server's listener uses
  keepalive too (30 s, 3 probes 10 s apart).
- **Admission.** #98's per-device caps still apply: two waiting requests
  per device. At the cap, a device's newest wait for a vault replaces its
  oldest wait for the same vault (answered `304`), so a device whose
  connections dropped silently is not refused until they expire. Waits for
  other vaults are never replaced.
- **Ending early.** A server shutdown ends every wait at once (`503`,
  `Retry-After`). A revoked device's wait ends within 10 s, and the
  authorization is checked again before any answer, so a wait woken by a
  commit made after the revocation returns `401`, not the change. On the
  client, a new binding, disabling sync or locking the vault cancels the
  request in flight; a changed connection (`pm sync connect`) is noticed by
  the next local check, within 25 s.
- **Proxies.** Reverse proxies often end a request idle for 60 s. A long
  wait that ends without progress after at least 25 s but before its end
  is taken as cut by something in between, not as a failure. The client then
  waits 25 s at a time for an hour before trying a long wait again. An
  answer in less than half the wait with no progress (a server that does
  not hold requests) is paced like a failure, never looped.
- After a change it could not apply (a conflict), the watcher waits from the
  newest version it has seen, so it does not report the same change again.

The sync loop makes no request of its own while healthy. It retries a failed
sync with exponential backoff (60 s after the first failure, doubling up to
15 min) and a stuck one in full every 30 minutes. A network-free local check
every 25 s catches edits by other processes. During a backoff nothing else
starts a sync either: not an edit, the local check or a cloud change the
waiting download reports. The check at the end of the backoff finds them,
and the reported change is applied then. Commands start a sync at once, and
a command, an unlock or a session switch ends the backoff: they are the
person's own actions, and a command reports its own failure.

**Local edits** are paced from the end of the last sync, not from the
latest edit:

- The first edit after a quiet period (no sync in the last 250 ms) starts a
  sync at once, without the fixed 250 ms pause every edit used to wait.
  Two CLI devices on one machine, synchronized through a local server, saw
  an edit about 280 ms sooner (median 1,058 ms to 779 ms with every file
  on a disk that flushes slowly; the rest is flush time).
- An edit within 250 ms of the end of a sync waits until 250 ms after that
  end. Every edit made meanwhile goes into the same upload, because a sync
  reads the state it uploads when it starts. A burst of edits therefore
  costs the leading upload plus at most one per 250 ms plus the sync's own
  time. A steady stream of edits still uploads at that rate, since new edits
  never move the deadline.
- An edit made while a sync runs is uploaded by the next sync.
- After failed syncs the window grows with the backoff (doubling, at most
  30 s) and resets after a success, so editing never retries a failing sync
  faster than once per window.

Idle cost per vault: about 0.22 requests per minute (one wait per 270 s),
compared with 2.4 with 25 s waits and about 4.4 before waiting downloads (an
events request per 25 s plus the 30 s `GET` recheck). Through a proxy that
cuts idle requests at 60 s it is 2.4.

## Downloads, gaps and conflicts

- A device whose base is missing, unreadable or not where the server's
  records continue treats the chain as a gap. It downloads the full chain,
  verifies it from the anchor and applies it with the usual revision checks.
- Applying a chain adopts the anchor's key block unless the local one wins
  the generation rule below, so a credential change made
  elsewhere reaches every device, whether it arrives as a bare snapshot or as
  the anchor of a chain whose deltas came later.
- Conflict review and resolution rebuild the cloud state from the full chain
  (with any blobs it needs) on the unlocked device and reuse the comparison,
  merge and recovery-copy code.
- A merge cannot merge credentials, so the key blocks' authenticated
  credential generation decides ([storage-log.md](storage-log.md)): the
  higher generation wins, and at equal generations the larger key-block
  digest wins on every device. Applying a cloud copy whose key block loses
  is refused, so a rolled-back server never brings back older credentials.
  A rotation takes the next generation, and its commit also adds the
  previous write key to the write-key history (*Write key*).

## Server storage (layout v4)

```
vaults/<id>/<version>.vault   a full snapshot (the client's bytes)
vaults/<id>/<version>.delta   a delta record (the client's bytes)
vaults/<id>/head              "pm-sync head v2\n<record file>\n<write-key SHA-256>\n"
vaults/<id>/blobs/<blob id>   attachment blobs
```

The chain is the head record and the records its delta headers name, at most
2,048. The server checks every link, sequence number and running total when it
loads a vault. To commit, it:

1. stages the record and a new `head` and fsyncs both at the same time;
2. renames the record into the vault directory;
3. renames the new `head` over the old one;
4. fsyncs the directory before acknowledging.

Every crash point is covered in *Flushes and crashes*.

The acknowledgement gets its own write deadline when it starts, after the
commit: time spent waiting for the vault lock or flushing to disk never
cuts off the reply to an upload that committed.

A write-key change rides on the same rename. Retention keeps `--keep`
snapshots. A snapshot commit removes every delta of the chains it
supersedes, since they are never served again.

Chain length costs nothing per commit or per download: a delta commit
writes its record and the head and appends to the in-memory index (no
directory listing, no rereading earlier records), and a download of the
records after a version reads only those. `BenchmarkLongChain` in
`sync-server/long_chain_test.go` commits 2,048 deltas and downloads each
after its commit: without fsync, the median commit took 0.19 ms over the
first 64 deltas and 0.20 ms over the last 64, and the download of the new
delta 0.04 ms in both (before the in-place index append and the search from
the head, the last 64 cost 0.31 ms and 0.08 ms). Work that does scale with
the chain is bounded by it and runs rarely:

- Startup verification rehashes each current chain once: at most 2,049
  files, whose deltas total at most the anchor's size.
- A snapshot commit lists the vault directory and reads each delta's header
  to remove the superseded chain and collect blobs: once per chain.
- A download opens the anchor, then each delta only while sending it, so it
  holds about two descriptors whatever the chain's length; the framing adds
  41 bytes per record (84 KiB for a whole chain). A download pins the chain
  it reads: a chain a new snapshot supersedes stays on disk exactly while a
  download reads it. Each snapshot commit and the end of each download of a
  superseded chain remove every superseded chain no download reads, and
  startup, where nothing reads, removes every chain but the current one
  once that chain has verified (the same pass, so each chain is hashed
  once). A vault that fails verification keeps every file, and so does a
  vault directory without a head (docs/cloud-sync-admin.md). Pruning decides
  by the verified chain in memory: no record it names and no blob it
  declares is removed, whatever the file says now.
- Every delta is a file: a vault holds at most 2,048 delta files in its
  current chain. Each superseded chain kept for a reader needs a download in
  progress, so at most 16 are kept server-wide (2 per device), each at most
  the size of its anchor (whose file the download also keeps open) plus as
  much again in deltas, for at most its download's write deadline. On a
  filesystem with 4 KiB blocks a full chain of small deltas occupies about
  8 MiB. The free-space floor reads the filesystem's free space, so it
  counts the blocks really used; an upload that would fit once a download
  of a superseded chain ends is told to retry (`503`), not refused (`507`).

Blobs are bounded per blob (5 MiB attachment plus 48 bytes) and per vault
(128 MiB), and are subject to the free-disk floor and admission. A blob is
collected once no retained delta declares it and it is older than one hour
(the window between uploading a delta's blobs and the delta itself).
Collection runs under the vault lock after each snapshot commit (or when
the last download of the superseded chain ends), before a blob is refused
over the per-vault bound, and at startup. A delta commit checks under the same lock that its blobs exist, so
a committed record never names a collected blob.

## Flushes and crashes

A flush (`fsync`) is most of the time an edit needs to reach another device,
so flushes that need no order between them run at the same time, and work
nobody has to wait for happens after the change is visible. `‖` joins files
flushed at the same time; *dir* is the flush that makes the renames before
it durable:

| Step | Flushes, in order |
|---|---|
| Local edit (storage-log.md) | manifest → *dir* |
| Pending record, before an upload | checkpoint → *dir* |
| Server commit | record ‖ head → *dir* → reply |
| After the reply | manifest (synced marker) ‖ base ‖ checkpoint → *dir* → *dir* |
| Applying received deltas | manifest → *dir* → **visible** |
| Half a second later, if no upload came first | base ‖ checkpoint → *dir* |

An edit therefore waits for eight flushes, one after the other, before it is
visible on the next device: two each for the edit, the pending record, the
server's commit and the receiver's apply. It was thirteen when the server
flushed its two files in turn and the receiver saved its checkpoint before
it showed the change.

**What a crash can leave.** A flushed file keeps its contents and a flushed
directory its names. Of the renames since the last directory flush, a device
may keep any subset, in any order. The server assumes that one directory's
renames survive in order (the last ones may be missing), as journaled Linux
filesystems keep them. It always did: both of its renames have always shared
one directory flush.

**The uploading device.** The local edit and the pending record are durable
before the upload starts. What a crash after the server's commit can leave:

| Marker | Base | Checkpoint | Next sync |
|---|---|---|---|
| old | old | pending | The cloud head is a pending upload, so it is adopted (*Lost replies*). If the vault changed after the upload, nothing proves which cloud version it follows: it is compared, and a conflict keeps both copies. |
| new | old or new | pending | Adopted the same way. The marker names the pending record's history, which also proves later edits. A new base names another checkpoint and is ignored. |
| new | old | new | The base is ignored: the next upload is a full snapshot. |
| new | new | new | Complete. |

A new checkpoint without the new marker is impossible, because the directory
is flushed between them. It must be: the checkpoint would name a history that
storage does not record, and the next edit would end in a needless conflict.
The base and the checkpoint need no order, since each is only used with the
other.

**The receiving device.** One manifest write carries the received changes,
the synced marker and the **received step**: the cloud version that was
applied and the version the checkpoint named before it. They survive together
or not at all, and the changes are visible once that write is durable. Nothing
waits for the base and the checkpoint: the process keeps them in memory, reads
them from there, and saves them half a second later, so their flushes do not
compete with an edit made right after the change appears (`cloud::saving`).
An upload before that writes its pending record as usual, and its reply
replaces both. What a crash can leave:

| Manifest | Base | Checkpoint | Next sync |
|---|---|---|---|
| old | old | old | Downloads the changes again. An edit made meanwhile is an ordinary concurrent edit. |
| new | old or new | old | The checkpoint still names the version the received step started at, so it is first moved along that step. Then the sync goes on as usual: an unchanged vault is up to date, an edited one uploads onto the version it received. |
| new | old | new | The base is ignored: the next upload is a full snapshot. |
| new | new | new | Complete. |

An edit made after the change is visible replaces the manifest again, whether
the checkpoint is saved by then or not. That manifest carries the marker and
the step along, so the table holds for it too, also when another process made
the edit.

The step is authenticated with the manifest and is only taken from exactly
the version it started at. A restored older layout records an earlier step,
which does not start at the newer checkpoint's version, so it stays an older
state (*Lineage*). A merge, or a marker for another state, clears the step;
edits, credential changes and data-key rotations keep it with the marker.
Upload conditions do not change: the upload onto the received version still
carries it as `If-Match`.

At most one checkpoint is held: more received changes save it before they are
applied, because their step must start at the version on disk. The end of the
process saves it too, and a deleted vault drops it. If it cannot be saved,
the next sync restores it from the step. The cost of losing it is its base:
the next upload is one full snapshot.

A held checkpoint counts only while the disk still has the one it replaces.
If another process synchronized the vault, turned its sync off or removed its
checkpoint, the disk decides, and the held one is dropped. The save compares
the two and renames its files under a lock (`sync.lock` in the vault
directory) that every write or removal of a checkpoint takes, so it never
replaces one that another process has just written. A checkpoint restored
from the step is saved the same way, and restored again from the one on disk
if that changed meanwhile. Files are flushed before
the lock is taken and the directory after it is released: nobody waits for a
flush there.

A full download takes the same steps, but saves its checkpoint before it
lets go of the vault.

**The server.** Nothing is renamed before both files are flushed:

| Record | Head | After a restart |
|---|---|---|
| staged | staged | The old version. Startup removes the staged files. |
| renamed | old | The old version. The new record is in no chain. |
| renamed | new | The new version, complete. The reply may be lost: the uploader finds its pending record. |

The reply is sent only after the directory flush, so an acknowledged version
is never lost.

**Tests.** `vault/sync_crash_tests.rs` rebuilds every state in the first two
tables from the steps the code really takes, also with an edit during the
checkpoint save, an upload before it and a second download. It starts a device from each, with and without an edit after
the crash, and synchronizes it with the cloud. No
edit may be lost, no deleted item may return, and no upload may replace a
cloud copy it does not follow. `sync-server/crash_test.go` does the same for
the server's commit.

## Security analysis

Threat model: a malicious or compromised sync server, a network attacker
(TLS is required off-loopback), stale devices, and a stolen device token.

- **Confidentiality.** Records and blobs are encrypted end to end under
  subkeys of the data key. The server sees the vault ID, padded record
  sizes, blob IDs and sizes, sequence numbers and chain versions.
  Revisions, the state summary and every item field are inside the
  ciphertext. Blob IDs are keyed MACs, so equal attachments in different
  vaults have unrelated IDs.
- **Integrity, reordering, dropping, splicing, replay.** Every byte is
  authenticated, and the header is associated data. A record from another
  vault, chain or position, or with a different predecessor, fails
  verification. The client then falls back to the full chain; a full chain
  that still does not verify is reported as a sync error and nothing is
  applied. A tampered blob fails its own authentication.
- **Rollback and freshness.** The server can always claim that nothing
  changed. Anything it does serve must advance the authenticated revision,
  and an older chain is refused like a rolled-back snapshot. Conflict review
  never restores an older credential (see above).
- **Writes.** The write key proves knowledge of the data key, and the server
  holds only its hash, so a server-side leak does not enable writes
  elsewhere. A stolen device token alone can read ciphertext but cannot
  overwrite, append to or fill a vault with blobs, and cannot create a vault
  without a creation permit, so it cannot claim a vault ID first.
- **Write-key history.** Earlier write keys are kept encrypted under the
  current data key. They prove only knowledge of earlier data keys, which an
  attacker who has one already has. The server accepts only the hash it
  holds, and the first full snapshot after a rotation replaces it.
- **Divergence.** The summary check means a receiver never accepts a state
  that differs, in items or item revisions, from the sender's.
- **Restored layouts.** A vault restored from a backup, or a checkpoint
  damaged or removed, never replaces the cloud copy unseen: without proof of
  descent (*Lineage*) the client compares instead of uploading, and every
  replacing upload is conditional on the version the checkpoint names.
- **Limitations.** Padding hides sizes only to within a bucket, and the
  number and timing of records stay visible. A server can withhold records,
  which is equivalent to claiming nothing changed. A server restored from a
  backup that holds a write key the vault has already dropped refuses its
  uploads until an administrator moves that vault aside and a device
  uploads it again.
