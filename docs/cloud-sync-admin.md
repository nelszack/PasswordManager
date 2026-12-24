# Cloud sync administration

For normal setup, start with [Sync with a self-hosted server](cloud-sync.md).
For terminal commands, use the [CLI walkthrough](cloud-sync-cli.md).
This page covers manual installation, credentials, recovery, and storage.

## Hosting requirements

The server targets Linux and builds with Go 1.24 or newer. Clients connect over
HTTPS, typically through a reverse proxy or a private-network HTTPS endpoint. Install and update the server
separately; Password Manager no longer manages SSH destinations or remote services.
For a user service to run after logout, arrange an appropriate systemd user
session and unattended startup policy on the host.

## Manual server installation

Build on a development machine so the server needs neither Go nor source
and build caches. The service targets Linux and uses only Go's standard library.
Choose `GOARCH=amd64` for an x86_64 server or `GOARCH=arm64` for an ARM64 server;
check `uname -m` on the host. Replace `user@server` with your SSH destination.

```bash
cd sync-server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /tmp/pm-sync .
scp /tmp/pm-sync user@server:/tmp/pm-sync
```

On the server:

```bash
install -Dm755 /tmp/pm-sync ~/.local/bin/pm-sync
mkdir -p ~/.local/share/pm-sync
chmod 700 ~/.local/share/pm-sync
~/.local/bin/pm-sync --data ~/.local/share/pm-sync
```

The default listen address is `127.0.0.1:8788`. The service speaks plain HTTP
on loopback, so expose it to clients through something that terminates HTTPS
with a certificate your devices trust. Common choices:

- **A reverse proxy** such as Caddy or nginx with a publicly trusted certificate
  (for example, from Let's Encrypt). With Caddy, a site block containing
  `reverse_proxy 127.0.0.1:8788` is enough.
- **A private-network HTTPS endpoint**, if your devices share a VPN or mesh
  network. For example, Tailscale Serve can publish the loopback service to
  your tailnet (`tailscale serve --bg --https=8443 http://127.0.0.1:8788`);
  see the [Tailscale Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve).

Use the resulting HTTPS URL, including any nondefault port, on clients. If the
proxy runs in a different network namespace or host, make sure it can reach the
service's listen address.

**Idle timeouts.** Automatic sync keeps one waiting download per armed vault
open for up to 270 seconds with no bytes flowing (see *Transfers and
timeouts*). Many reverse proxies end such a request after 60 seconds: with
nginx, set `proxy_read_timeout 300s;` (and `proxy_send_timeout 300s;`) for the
sync location. Caddy's `reverse_proxy` has no such default. Clients notice a
cut wait and fall back to 25-second waits for an hour, which works through a
60-second limit at about ten times the idle request rate. Clients need only that URL and a separately issued
device token, as shown below.
Desktop/CLI clients permit localhost HTTP for development; Android's connection
form requires HTTPS. Clients do not follow
redirects or use environment HTTP proxies.

For a background user service, install `sync-server/pm-sync.service` into
`~/.config/systemd/user/pm-sync.service` on the server. Stop the foreground
process first, then run:

```bash
systemctl --user daemon-reload
systemctl --user enable --now pm-sync.service
```

This starts with the user's systemd session. Configure unattended startup on
the host if the server must run without an active login. Service logs contain
startup and errors, and one line per commit with the vault ID, new version,
record kind and size, and the committing device's credential ID (the ID
`--revoke-device` takes); never vault contents or tokens.

To confirm that the service running on a data directory is the installed
executable (for example after an update), run on the server:

```bash
~/.local/bin/pm-sync --data ~/.local/share/pm-sync --health-check http://127.0.0.1:8788
```

It reads the running build and a random per-process instance ID from the
data directory's lock file, which only the running server holds, and checks
that the server answering at that address reports the same instance ID, so
another process on the port cannot pass for it. `GET /v1/health` itself
reports the protocol, features and instance ID to anyone, and the exact
version and build only to requests with a registered device token.

The unit is sandboxed: the filesystem is read-only except `~/.local/share/pm-sync`
(change `ReadWritePaths` together with `--data` if you store vaults elsewhere),
it gets a private `/tmp`, may only open IP and Unix sockets, cannot create
namespaces or writable executable memory, and is limited to the
`@system-service` system calls, 512 MiB of memory, and 128 tasks. In a user
unit, `ProtectSystem`, `ProtectHome`, `ReadWritePaths`, and `PrivateTmp` are
implemented with an unprivileged user namespace. If the service fails to start
with a namespace or permission error, the host disables unprivileged user
namespaces (for example, `kernel.unprivileged_userns_clone=0` or an AppArmor
restriction); either allow them for this user or comment out those four lines.
`MemoryMax` and `TasksMax` take effect only when the user manager has the memory
and pids controllers delegated, which is the default on current systemd. Check
the result with `systemd-analyze --user security pm-sync.service`.

## Manual device enrollment

On the server, generate a separate credential for each device:

```bash
~/.local/bin/pm-sync --data ~/.local/share/pm-sync \
  --add-device laptop --credential-file ~/laptop-sync-token
```

This creates a private token file and prints its path and revocation ID. Transfer
that file privately to the laptop. Tokens are never accepted as CLI arguments.
Then, on the laptop:

```bash
pm sync connect https://sync.example.com --token-file ./laptop-sync-token
```

Replace `https://sync.example.com` with your server's HTTPS URL, including any
nondefault port (for example, `https://sync.example.com:8443`).

Omit `--token-file` to paste it into a hidden prompt. The client saves the token
in its private configuration directory as `sync-token`, separately from
`config.toml`. Treat transferred credential files as secrets. The server stores
only token hashes, labels, and creation dates. On Android, enter the token in
**Settings → Cloud sync settings / download vault**; it is stored using Android
Keystore instead of the desktop token file. Every enrolled device has access
to all vaults on this personal server; multi-user vault access controls are not
implemented.

Revoke a device immediately, without restarting the server. A waiting
download the device already holds ends within 10 seconds, and never delivers
a change committed after the revocation:

```bash
~/.local/bin/pm-sync --data ~/.local/share/pm-sync --revoke-device ID_PRINTED_DURING_ENROLLMENT
```

### Creation permits

The first snapshot of a vault ID registers that vault's write key, so the
server accepts it only from a device that holds a **creation permit**.
Otherwise any enrolled (or stolen) device token that knows a vault ID could
create it first, for example after the upgrade below moves the old vaults
aside, and lock its owner out. Before a device's first `pm sync enable` of a
new vault, allow it:

```bash
~/.local/bin/pm-sync --data ~/.local/share/pm-sync --allow-create DEVICE_ID \
  [--vault VAULT_ID] [--permit-ttl 1h]
```

`DEVICE_ID` is the revocation ID printed at enrollment. A permit is for one
device and, with `--vault`, for one vault ID. It expires after `--permit-ttl`
(default one hour), and the first vault the device creates uses it up.
Granting again replaces the device's permit, and revoking the device removes
it. Permits are files in `permits/` and take effect without a restart.

A creation durably marks the permit as claimed for its vault before the commit
starts, so one permit never creates two vaults, even at the same time. After
the commit publishes, the permit is removed; if the commit fails, the claim is
released. If the server stops in between, startup removes a claimed permit
whose vault's head verifies and releases one whose vault has no head. A
permit claimed for a vault that fails verification or cannot be read stays
claimed until a start can tell. A permit that could not be removed
is logged and stays claimed (unusable) until the next start.
Writes to an existing vault need no permit: its write key authorizes them.

Enrollment is an administration command, not an unauthenticated network endpoint.
Transfer each device credential privately. There is no client-side SSH enrollment
or single-use pairing-code exchange.

## Conflicts and password changes

An upload names the remote version it started from. The server atomically rejects
stale uploads. If both local and remote contents changed, neither copy is
replaced. Review differences in **Settings → Sync → Review
conflicts**. The desktop shows local and cloud labels side by side. Choose all
local, all cloud, or select a side for each differing field, then choose **Apply
selected values and sync**. Save or discard unfinished item edits first.

Names, usernames, URLs, and deletion states are shown; passwords,
notes, and protected groups remain redacted. Metadata (item type, additional
URLs, and custom fields), password history, authenticators,
and Duo credentials are selected as complete groups. The password-change time
follows the selected primary secret. No choice is preselected.
When an item exists on only one side, choosing the absent side removes it from
the resolved vault. Two devices that add items while offline can assign the same
numeric ID to unrelated items. Because an item's creation time never changes,
items that share an ID but differ in creation time are treated as separate: the
review lists them without choices, and resolution keeps both, giving the cloud
item the next free ID (shown in the review). Delete either one afterwards if it
is unwanted. There is no automatic three-way merge.

The CLI exposes the same review and choices:

```bash
pm sync conflicts
pm sync resolve --review REVIEW_TOKEN \
  --choose 1:name:local --choose 1:password:remote --choose 1:history:remote
```

Use the exact field names and token printed by `conflicts`, supplying one
`--choose ITEM_ID:FIELD:local|remote` for every reported difference. The example
assumes only those three fields differ. Items reported with an empty `fields`
list are kept on both sides and need no choice. If no fields differ but
ciphertexts do, `pm sync resolve --review REVIEW_TOKEN` reconciles them without
field choices.

Resolution rejects stale reviews if either snapshot, the unlock session, or
connection changed. Refresh the review and choose again. Before applying,
the client saves both complete encrypted versions as separate local vault files
with synchronization disabled, and reports their filenames. These recovery copies
use the corresponding original password or external key and retain history and
trash. They remain until you explicitly delete them.

The resolved vault is saved locally and uploaded against the reviewed cloud
version. A later remote edit is preserved as another conflict; an offline upload
remains pending. Check current state before retrying an uncertain operation.
If another device rotated the vault's data key so this session cannot decrypt
the cloud version, follow
[After replacing the encryption key](#after-replacing-the-encryption-key) there.

Do not edit sync checkpoint files to bypass conflict checks.

Changing a master password or external key only rewraps the vault's data key,
then uploads one full encrypted snapshot carrying the new wrapping. A peer that
holds the data key (an unlocked session) applies it like any other update, and
from then on its local copy opens only with the new password or key file. Until
a peer applies that snapshot, its local copy still opens with the old
credentials.

Each password or key change gets the next **credential generation**, an
authenticated counter in the vault's key block. When two copies meet (a conflict
resolution, or applying a cloud update), the higher generation's password or key
file is kept, so a replayed, restored or withheld older copy never brings back an
older password. If two devices changed the password at the same time (the same
generation), every device settles on the same one of the two. The device whose
change lost shows a notice naming the recovery copy that its password or key
file still opens: the resolution message (CLI and desktop), the desktop's cloud
warning after a background sync, or a dialog in the Android app. Unlock with the
password that won from then on.

Changing the password or key file does **not** revoke anyone who already obtained
the data key, for example with the old password and an older snapshot, recovery
copy or backup: run `pm storage rotate-key` on one device to replace the data
key itself.

### After replacing the encryption key

Sync every device **before** you run `pm storage rotate-key` (or **Replace
encryption key** in the desktop and Android apps). Afterwards the other devices
cannot decrypt the new snapshot with their session, so a change that exists only
on one of them can no longer be merged. They keep their local vault and report an
error. Let the device that replaced the key sync, then on each of the others:

1. Download a separate copy with `pm sync pull CLOUD_VAULT_ID --copy`, and unlock
   it with the vault's current password or key file.
2. Turn sync on for the new copy (`pm sync enable`), then run `pm sync now` and
   wait for it to succeed. A copy starts with sync off and can lack the newest
   changes until its first sync; editing it before that can cause a sync conflict.
3. Compare it with the old local vault, and copy over by hand anything only the
   old one has, such as items added or changed while that device was offline.
4. Sync the new copy again. Delete the old local vault only after that succeeds
   and nothing in it is missing from the new one.

The server cannot forge authenticated vault contents, but it can withhold or
replay old encrypted data. Every saved change, conflict resolution, and password
or key change increases the vault's encrypted revision number, and clients
apply a downloaded snapshot only when its authenticated revision is greater than
their own (or it holds identical contents). A server restored from an older
backup, or one that replays an old snapshot, therefore cannot silently roll back
a client that has seen newer data: sync stops with "Cloud copy is not newer than
this vault", keeps the local vault, and asks for a conflict review. Resolving
that review uploads a vault with a higher revision, so the server catches up.
This protects each client against rollback below what it has already seen; a
device that has never synchronized (for example, a fresh `pm sync pull`) still
trusts whatever the server returns, and a server can always withhold updates.

## Transfers and timeouts

A sync normally takes one request. Without local changes the client asks for the
vault only if its version differs from the last one synchronized
(`If-None-Match`; an unchanged vault answers `304 Not Modified`). With local
changes it uploads directly against the last synchronized version (`If-Match`);
if the cloud moved on, the server answers `412` without replacing anything and
the client downloads the current version to compare. Uploads larger than
192 KiB first check the cloud version, so a stale upload is not transferred.

Request headers must arrive within 10 seconds and ordinary requests finish
within 60 seconds. The exception is a waiting download (`Prefer: wait=N`, at
most 270 seconds): the server answers it when the vault changes or the wait
ends, extends that request's own deadlines for the wait, and gives the reply
an ordinary deadline again. Clients ask for the whole 270 seconds, about 0.22
requests per minute per idle device and vault, and allow for the wait on that
request only. TCP keepalive (every 15 s when idle on the client, 30 s on the
server) notices a connection that died without a close within about a
minute. Keepalive probes are packets on the open connection, not requests. A vault transfer instead gets a budget from its size: 60
seconds to get going, then an average of at least 32 KiB/s, and never more
than 60 seconds without progress, so large vaults work over slow links while
a client that trickles bytes is cut off after about a minute. Uploads must
declare their size (`Content-Length`). Clients apply a similar rule: small
requests have a 35-second limit, transfers a 35-second idle limit.

The server runs at most 16 vault transfers (uploads and downloads with a
body) at once and refuses more with `503`. One device credential may hold at
most two of them and two waiting downloads (`Prefer: wait`); beyond
that it gets `429` with `Retry-After`, so a misbehaving or stolen credential
cannot starve other devices. A device that comes back after its connections
dropped without a close (sleep, a network change) is not refused until its
old waits expire: at the limit, its newest wait for a vault replaces its
oldest wait for the same vault. Stopping the server (`SIGTERM` or `SIGINT`)
ends every waiting download at once with `503` and `Retry-After`, and lets
transfers in progress finish for up to 15 seconds. Version checks (`HEAD`, `304` answers) and vault
listings take no transfer slot and never wait for a vault's lock. Only
admitted transfers wait while another commit to the same vault is being
written; such a wait ends when the client disconnects, or with `503` and
`Retry-After` after 60 seconds.
A failed upload reports its cause: `413` for a vault over the 128 MiB limit,
`507` when the server's disk is full or the vault limit is reached, `503` when
the device gave up on the upload (it disconnected, or downloaded the vault in
full since: see the fence in [docs/sync-deltas.md](sync-deltas.md)), `408` when
the client stopped sending, `411` when it did not declare `Content-Length`, and
`400` for an interrupted or empty body.

## Storage and recovery

The server keeps the filesystem holding its data directory from filling up:
an upload is accepted only if it leaves at least `--min-free BYTES` free
(default 200 MiB), counting the uploads already in progress. When an upload
does not fit, the server first deletes retained snapshots (and the deltas
chained to them), oldest first across all vaults, and refuses the upload with
`507` only if it still does not fit; current copies are never deleted. The
service retains three snapshots per vault, including the current one
(`--keep COUNT`), stores at most 64 vaults (`--max-vaults COUNT`), and limits
each encrypted vault to 128 MiB and each delta to 16 MiB. A new upload is
complete before old versions are pruned; this keeps the previous current
version available if saving fails. Disk and limit errors leave existing
committed vaults intact. The `--max-storage` byte quota of earlier servers no
longer exists; remove it from service units before updating.

Files live under `vaults/VAULT_ID/` (storage layout v4,
[docs/sync-deltas.md](sync-deltas.md#server-storage-layout-v4)):

- `VERSION.vault` holds a full snapshot and `VERSION.delta` a delta record,
  each stored exactly as the client sent it, where `VERSION` is the SHA-256
  of the file's bytes;
- `head` names the current record and holds the SHA-256 of the vault's
  write key;
- `blobs/` holds attachment blobs.

Device records live under `devices/`. Only one server process can own a
storage directory. At startup the server reads every vault's head, rehashes
the records of its chain and checks every link. It then answers requests
from that in-memory index, updating it on each commit, so change files
under `vaults/` only while the server is stopped. A vault that fails
verification is logged at startup and is neither served nor overwritten
(listing vaults fails) until it is repaired. Nothing of such a vault is
deleted, not by startup cleanup, retention or freeing space: its files stay
exactly as they are for the repair.

A vault directory without a `head` keeps every file too, since its head
may have been lost after uploads were acknowledged; startup logs "vault ID
has no head" for it. Only a directory that holds nothing but staging files
(`.pending-*`) is removed. If it holds a delta or a blob, it is treated like
a vault that fails verification. If it holds only snapshots, the vault is
absent to devices (`404`, not listed) but still counts against
`--max-vaults`, and freeing space never removes its snapshots. A device
that synchronized such a vault reports "Cloud vault is missing; local vault
preserved" and uploads nothing.

To recover a vault without a head that holds only snapshots, issue a
creation permit for the owner's device and vault
(`pm-sync --data <data> --allow-create DEVICE_ID --vault VAULT_ID`). On that
device, delete `<vault>.sync.json` and `<vault>.sync-base` next to the vault
and run `pm sync enable`. That first upload continues the existing
directory: once its head is durable, the staging files go, and the old
snapshots count as previous snapshots for `--keep`, the newest kept first.
The other devices then sync as after any full snapshot from another device:
they compare it with their copy, and a conflict keeps both copies. For a vault with a lost head that still holds
deltas or blobs, stop the server, copy out what you need (see below) and
move the directory aside before the same steps.

Administrators can recover
retained snapshots from the filesystem; there is no network history or
restore API yet. A retained `VERSION.vault` is a complete encrypted vault:
copy it out and open it with its password or external key. A commit is
acknowledged only after the record, the new `head` and the directory are
flushed to disk. The server, CLI, desktop app, extension and Android app are
released together; run the same version of each.

After a full snapshot, clients upload only the items that changed, as
end-to-end encrypted delta records chained to that snapshot. At most 2,048
deltas follow one snapshot and their total never exceeds the snapshot's
size, so clients upload a new full snapshot regularly. Each delta is a file
of at least one filesystem block: plan for up to about 2,050 files and, with
4 KiB blocks, 8 MiB of small deltas per vault on top of its snapshots. A
full snapshot removes every delta of the chains it supersedes, except a
chain a download is still reading, which goes when that download ends (at
most 16 such chains server-wide, 2 per device); a restart removes them all once the current chain has
verified.
Deltas reference
attachments as blobs that are uploaded once per vault. The server keeps a
blob while a retained delta declares it, or for an hour after its upload,
and limits a vault's blobs to 128 MiB. That cap is checked when a blob
commits, under the vault's lock, so space is not reserved per device. A blob
past it is refused with `409` (not `507`). The client then uploads a full
snapshot, after which the superseded blobs are collected. A device can stage at most two
transfers at a time (each blob at most 5 MiB), so one device cannot hold the
staging space of a vault. Every write must carry the vault's write key, a key
derived from the vault's data key whose hash the first upload stores; a
device token alone cannot change a vault, and creating one needs a permit. `GET /v1/health` reports
`"features": "sync-v2"` and `pm-sync-server --version` reports
`"protocol": 2`.

Clients store nonsecret checkpoints next to each local vault as `.sync.json`,
containing its server origin, expected identity, remote version, ciphertext
hash and enable state, and an encrypted `.sync-base`. The base holds the
chain position and the item revisions of the synchronized state, from
which the next delta is built. An interrupted upload acknowledgement is
reconciled by checking whether the cloud bytes already equal the local
bytes. In ambiguous cases the client preserves both copies and reports a
conflict.

### Upgrading to sync protocol 2

Protocol 2 changes the wire format, the version format and the storage
layout, and protocol 1 clients cannot talk to it. Upgrade the server and
every client together:

1. Make sure every device has synchronized and has no conflict, then stop
   automatic sync, or quit the desktop apps and the extension's native host.
2. Stop the server and move the old storage aside, for example
   `mv /var/lib/pm-sync/vaults /var/lib/pm-sync/vaults.v3`. Keep
   `devices/`: device tokens stay valid. A protocol 2 server does not read
   layout v3 vaults.
3. Install and start the new server, then update the CLI, desktop app,
   extension host and Android app on every device.
4. On each device, delete the stale checkpoint and base next to the vault
   (`<vault>.sync.json` and `<vault>.sync-base`). A cached snapshot from the
   earlier release is regenerated automatically. Allow the first device to
   create each vault (`pm-sync --allow-create DEVICE_ID --vault VAULT_ID`,
   see *Creation permits*). Then, on that device, run `pm sync enable` (or
   turn on sync in Settings), which uploads its vault as the first protocol 2
   snapshot and registers its write key. On the other
   devices, download that copy with `pm sync pull VAULT_ID`, or run
   `pm sync enable` with their checkpoints deleted, which reports a conflict
   to review instead of overwriting.
5. Once every device syncs, delete `vaults.v3`.

Back up the server directory and keep separate encrypted client backups. Sync
replicates changes and does not replace backups.

## Validation

```bash
cd sync-server
go test -race ./...
go vet ./...
```

After building the Rust executable, run the actual two-device integration test:

```bash
cargo build --locked
python3 scripts/test_cloud_sync.py
```

This uses temporary profiles and loopback services and verifies initial download,
automatic updates, conflict preservation, comparison copies, and server restart.
Repository Rust/GUI checks and command-reference generation apply as usual.

## Device names

The label supplied to the server's `--add-device` command identifies that device's
credential. Labels do not grant different access rights: every credential on this
personal server can access its encrypted vault snapshots.

The label is for administrator recognition and does not have to match the
phone's Android device name or any app setting. Authentication checks the token
hash; a label or revocation ID is not a usable token. See
[connection troubleshooting](cloud-sync.md#connection-troubleshooting) for
unauthorized responses and Android's cleared credential input.

## Updates

Build a replacement server binary, stop the service, replace the executable, and
restart it. Retain a known working binary for administrator-managed rollback.
The client does not ship server source or perform remote updates. Keep the server
storage directory and issued credentials when replacing the executable.
