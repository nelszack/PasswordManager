# Security policy

This project is a local password manager. Passing tests and using established
cryptography do not constitute an independent security audit.

## Reporting a vulnerability

Report security weaknesses privately through
[GitHub's vulnerability reporting page](https://github.com/nelszack/PasswordManager/security/advisories/new)
when private reporting is available. If GitHub does not offer private reporting,
open an issue requesting a private reporting channel without publishing exploit
details. Do not put passwords, vault files, key files, session tokens, OTP
secrets, Duo activation links or signing keys, or unredacted browser traces in
an issue or report.

Include the affected version and platform, the relevant trust boundary, expected
and observed behavior, and a minimal reproduction using synthetic credentials.
For persistence problems, identify whether the operation failed before or after
file replacement. Coordinate disclosure with the maintainer while a fix and
regression test are prepared. No response-time guarantee is currently offered.

Use the newest available release. Older versions do not have a separately
maintained security-fix branch.

## Threat model

### Assets and boundaries

The assets are master passwords, external keys, decrypted entries, password
history, deleted items, TOTP/HOTP secrets and counters, Duo device signing keys,
passkey private keys, sync device credentials, and access to the unlocked
service through its owner-only local endpoint.

The trusted components are the local operating system and user account, the
`pm` executable, Android app and Keystore, their dependencies, and the installed
browser extension and its native-messaging bridge (`pm-bridge`). Websites, page scripts, imported documents, encrypted file headers, native
messages, and network responses are untrusted inputs.

Vaults and backups authenticate their ciphertext and format metadata with
XChaCha20-Poly1305 and 192-bit random nonces. Each vault has a random 256-bit
data key; the master password (Argon2id with a fresh random salt) or key file
(BLAKE3) only derives a key-encryption key that wraps it in the authenticated
header, and BLAKE3 derives a separate subkey of the data key for every kind of
stored object. Headers name a KDF profile from a fixed allowlist rather than
raw parameters, and every Argon2 run shares one process-wide memory budget
([key layout](docs/storage-log.md#keys)).
Vault filenames are random and password-independent. External key files must be
kept separately from application data. Vault, key and token files use owner-only
`0600` permissions on Linux/macOS and current-user-only ACLs on Windows.
Zeroize wipes owned secret memory; locking does not depend on a disk write.
Vault and backup writes enforce a 128 MiB encrypted-file limit before replacement.
Export and backup destinations cannot replace files in application data or
configuration directories, including through symlink aliases. An exclusive
operating-system file lock prevents two servers from sharing one data directory
and writing competing vault states.
Backup restoration enforces the same limit on the actual file read; external
key files must be regular files within a 1 MiB limit.
The server listens on a private OS-local endpoint, never a network port: a Unix
socket in an owner-only (`0700`) directory, or a named pipe with an owner-only
DACL that rejects remote clients. Both ends verify the peer's user (UID or SID)
before exchanging anything; same-user processes are trusted, as they could read
the vault service's files anyway. Requests and responses use a versioned,
named-field contract. The single vault worker
owns either locked state or a complete unlocked session with cached key material.
Private passwords, notes, custom-field values, seeds and signing keys own their
cleanup on drop; invalid requests and early returns follow the same lifetime rules.
Request memory (64 MiB) is admitted before a request body is read and held until
its reply is written; replies are admitted from a separate 64 MiB budget before
they are encoded. A small reserve in each keeps lock, stop and status requests
admissible under load.
The extension derives site identity from browser sender metadata and requires
site-scoped selection rather than trusting a domain supplied by page scripts.
Browser selections carry the reviewed vault/unlock-session identifier and item
revision, checked by the vault worker before secret retrieval or HOTP consumption.
OTP retrieval also revalidates the destination origin. Desktop edits and save/update prompts require their original unlock session, so a missed lock/unlock
between status polls cannot redirect them into another vault. Automatic site and
Duo lookups do not extend the inactivity timeout.
The extension has no full management/editing API. Site selectors receive summaries
and release only the explicitly selected, origin-bound item. OTP seeds and Duo
signing keys are never returned. Popup recovery checks and acknowledgements verify
the browser-provided extension ID and popup URL; save prompts can check outcomes.
The extension and bridge cannot unlock a vault or choose which vault is
open; unlocking happens only in the desktop app or CLI, and one vault is unlocked
at a time.
The service delays password attempts after five consecutive failures (doubling to
five minutes) for every client; this slows guessing through the service, though
a process that can read the vault file can still attack it offline. The optional SSH agent (off by default) serves only SSH-key
items whose "SSH agent" field is `on` or `confirm`, from the unlocked vault while it
is unlocked. `on` keys sign for any process of the same user, like OpenSSH's agent;
`confirm` keys wait for an explicit decision in the desktop app or CLI. Requests
marked as forwarded by OpenSSH's session binding are refused. The destination
shown is the one the SSH client reports; the binding signature is not verified,
because the caller is already a process of the same user. The agent never returns
private keys, refuses key addition and removal, and checks the peer's user ID on
an owner-only socket; on Windows its named pipe has a DACL for the current user
only, refuses remote clients, and must be the pipe name's first instance. Keyboard shortcuts only open the site-scoped picker.
Native OTP responses carry structured code, lifetime and counter data rather
than parsed terminal output. Secret and custom-field data responses preserve
the stored bytes, including whitespace and empty values.
Pending navigation records are consumed once and removed on expiration or tab
closure; periodic cleanup removes expired session records after worker restarts.
Site matching parses HTTP(S) URLs and compares scheme, normalized hostname,
and effective port; bare domains default to HTTPS. Ambiguous URLs fail closed.
Save prompts request summaries and never delay or replay form submissions based
on a password match. Unchanged logins explicitly selected through the secure
picker suppress save prompts using a short-lived fingerprint scoped to the
originating tab, frame, and origin. This comparison never fetches unselected
vault secrets; locking or disconnecting clears the fingerprints.
New Unix key files are private at creation; Windows key
writers deny shared data access until the private ACL is installed and the
writer closes. Terminal presentation escapes controls in imported metadata.
CSV exports reject formula-leading cells without rewriting credentials; JSON
exports preserve exact values for migration.

Duo enrollment and Push requests restrict hosts to HTTPS Duo endpoints, validate
certificates, disable redirects, and bound response sizes and network timeouts.
Push uses RSA-SHA512 signatures through AWS-LC. Device credentials stay inside
the encrypted vault; network waits carry signed requests without the private key.
Review tokens use an ephemeral MAC key that is omitted from serialization and
cleared on lock. Decisions re-fetch and validate the exact request and unlock
session before signing. The CLI requires interactive confirmation (an a/d choice
after review in interactive watch). Extension decision buttons require trusted
clicks and confirmation. The automatic Duo window uses browser-derived login
origins and matching login summaries, or a recent same-tab login for Duo-hosted
redirects. Duo-hosted challenges can also match the exact HTTPS api- issuer to
stored device enrollments, without exposing device credentials or allowing a
different Duo server to match. Its tokens and request data are never returned to
content scripts.
A trusted Approve/Deny click confirms the displayed request without another
dialog. Decisions bind to the reviewed request, active originating document,
and unlock session; navigation, dismissal and lock invalidate the window.
Verified Push requires
the code shown on the login page; codes from the Push payload are never supplied.
Unknown Push modes and unsupported device requirements block approval.
Duo network waits run outside the vault owner, and the extension routes lock/status
separately from Push requests. Enrollment commits require the original unlock
session and unchanged target item.

### What these controls protect

Dynamic shell completion runs before asynchronous runtime and application
initialization. Completion queries use CLI metadata and filesystem path hints,
without reading vault contents or configuration, unlocking a vault, or sending
commands to the server. The browser bridge is a separate executable with no
command parser or completion support.

Copying a locked encrypted vault without its password or external key does not
provide plaintext access. Ciphertext or authenticated-header modification causes
an authentication failure. This does not distinguish a wrong password from
modified ciphertext and does not prevent deletion or replacement of the file.

Explicit locking and inactivity locking remove server-held vault secrets and
cached encryption keys. Locking also requests immediate cleanup of the latest
server-owned clipboard secret, only if the clipboard still contains that value.
The clipboard worker retains its copy while retrying transient cleanup failures;
that buffer can outlive the locked vault when the clipboard is unavailable.
A manual cleanup failure is reported even though the vault itself has already
locked. Background cleanup failures appear in server status and, once the
extension next checks status, in its badge.

System-event locking uses the same session and clipboard cleanup path. OS
notification availability varies by platform and desktop; unavailable sources
are reported in status. Linux standalone-locker detection checks same-user
executables at 250 ms intervals. These notifications and checks supplement the
inactivity timer and cannot guarantee delivery before a forced suspend or process
termination. Resume notifications also request locking.

Vault mutations stage complete affected items and commit with an atomic
manifest replacement ([transaction storage](docs/storage-log.md)). A
pre-replacement failure discards the staged change. A directory-sync failure
after replacement retains the committed memory state and reports uncertain
durability; the operation must not be blindly retried. Rekeying rewraps the data
key in the manifest at the same opaque vault filename; after an interruption
exactly one of the old and new credentials opens the vault. If power fails
before directory sync completes, which one survives depends on the filesystem.
Keep both credentials until the rekey succeeds durably, or verify which
credential opens the vault after an interrupted operation.

Attachments are separate immutable encrypted blobs that items reference by a
keyed content digest ([attachment blobs](docs/storage-log.md#attachment-blobs)).
An unlocked vault holds no attachment plaintext; content is decrypted from its
blob only to view, save, export, back up or synchronize it, and that copy is
wiped after use. A blob is written before the manifest that first references
it and removed only after a durable commit no longer references it. Removing
an attachment unlinks its blob, which, as for other storage files, is not
secure erasure on SSDs or copy-on-write filesystems.

Mutation IDs provide bounded duplicate suppression within the current daemon,
and expected item revisions prevent stale edits. The daemon retains at
most 256 operation results and does not persist these receipts across restarts.
Unknown outcomes require explicit state inspection before the desktop or extension permits
another change; pending operations cannot be dismissed as unknown. Reconnection
and acknowledgement never replay the original write. Operation IDs do not
provide exactly-once guarantees for external Duo actions or clipboard effects.

### Limits

- Malware running as the same user, administrators, debuggers, or a compromised
  operating system can access unlocked secrets or connect to the local endpoint.
- `pm get` redacts secret custom fields by default. `--reveal-secrets` displays
  them, `--field NAME` prints a selected custom-field value, and `--password-only`
  prints the primary secret. `--field NAME --copy` copies without printing the
  value. `--json` returns the selected structured data without additional redaction. Terminal
  logs can retain explicitly revealed values.
- Autofill necessarily gives the selected secret to the destination page. A
  compromised website or browser can read it after delivery.
- Zeroization reduces the lifetime of application-owned buffers; it cannot
  guarantee removal from swap, crash dumps, OS buffers, allocators, or copies made
  by other software. Browser JavaScript has no reliable memory-zeroization API.
- Every desktop `pm` process hardens itself at startup and refuses to start if
  it cannot. On Linux it is non-dumpable with a zero core limit, which also
  stops same-user processes from `ptrace`-ing it or reading its memory through
  `/proc`. On macOS the core limit is zero and release builds deny debugger
  attachment. On Windows the hardening only configures crash reporting (no
  heap in reports, no dialog, the exclusion below) and immediate termination on
  a crash: it does not stop same-user processes from opening `pm` and reading
  its memory. A release-build panic ends the process, server included;
  unlock again afterwards. Swap is not covered: memory is not locked.
- On Windows, `pm` excludes its executable name from Windows Error Reporting
  with `WerAddExcludedApplication`. The exclusion is per user, persists in
  `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`
  after `pm` exits, and applies to any program that user runs named `pm.exe`.
  The browser's native bridge, `pm-bridge.exe`, registers its own, equally
  persistent exclusion under that name.
  Remove those values to undo them. If an exclusion cannot be registered and no
  existing HKCU or HKLM value covers the executable's name, that process
  refuses to start (a desktop launch shows the error in a dialog). `pm` does
  not change administrator `LocalDumps` policy; leave it unset for both names.
- Desktop lock/session changes drop live GUI item and editor state. Iced text
  widgets, text shaping, and clipboard integration can create additional copies
  outside the zeroizing secret wrappers; not all GUI allocations can be wiped.
  Closing the desktop window leaves the server and its existing lock policy active.
- Clipboard history managers and other applications can retain copied secrets.
  Auto-clear cannot retract those copies. CLI-generated copies have a separate
  detached owner and timeout; locking the server does not cancel these helpers.
  Process termination or an unavailable clipboard can prevent cleanup.
- Rekeying changes the credential, not the data key. Old backups, cloud
  snapshots, recovery copies, filesystem snapshots and historical copies remain
  decryptable with their original credentials, and the data key recovered from
  any of them (or from an unlocked device's memory) also decrypts current and
  future data until `pm storage rotate-key` replaces it. Rotation cannot reach
  copies made before it. Neither operation securely erases storage blocks or
  detects rollback to an older authenticated vault.
- CSV and portable JSON exports contain plaintext secrets. Protect their storage
  and handle them separately from encrypted backups. Portable JSON and encrypted
  backups include Duo Push credentials; CSV omits OTP and Duo credentials.
- A restored Duo enrollment uses the same device identity. Push decisions do not
  advance the local HOTP counter, but HOTP generation on separate vault copies
  has independent counters that are not synchronized.
- Duo mobile endpoints are undocumented and may change or reject this client.
  This client cannot provide mobile hardware attestation. Locking cannot recall
  an already-sent decision; a failed decision response can have an unknown outcome.
  Enrollment can consume an activation link even if the result cannot be saved.
- The KDF profile allowlist bounds what one header can demand, and the
  process-wide budget refuses derivations beyond it with a "try again" error;
  availability under hostile local files or authenticated clients is still not
  guaranteed.

## Security regression testing

Run the Rust and extension suites, strict linting, and browser end-to-end tests as
described in the [contributor guide](docs/development.md#testing). Persistence tests inject failures before replacement and
after replacement to check key adoption, rollback, and restart behavior. Subprocess
tests also exit abruptly at both stages of rekeying and reopen the surviving vault. Clipboard
tests check replacement, deadlines, lock cleanup, and transient failures.

The [fuzzing guide](fuzz/README.md) describes coverage-guided targets for encrypted
headers, native messages, and import parsers. Use synthetic data exclusively;
fuzz corpora, crash artifacts, and browser traces may preserve their inputs.

## Android client

The Android app embeds the Rust vault implementation and keeps encrypted vaults
in app-private storage. It does not expose the desktop server to the network or
host a web vault. Screenshot capture and Android cloud/device-transfer backups
are disabled. Explicit encrypted vault exports remain available.

The sync device credential is wrapped by a separate Keystore key that needs an
unlocked device when the phone has a secure screen lock. Without one there is no
locked state (and some Android versions cannot create such keys), so it uses a
key without that rule, replaced by the stricter key once a screen lock is set.
That move happens when the app next reads the credential, under the same lock as
saving it, so a new credential saved meanwhile is never overwritten by the old
one. If the move fails, the credential stays usable on the weaker key so sync
keeps working; the failure is logged, every later read tries again, and the
sync settings say the move is pending until it succeeds.

Each save wraps the credential with a new key under a fresh alias. The previous
key and credential are deleted only after the new pair is committed, so a save
that fails (for example because the phone locked meanwhile) leaves the previous
credential readable. If the commit reports failure, its write may still land, so
the app points the preferences back at the previous credential and deletes the
new key only once that commit succeeds; if it fails too, both keys are kept
until a later commit settles which one the stored credential names.

Removing the screen lock makes the stricter key unusable before Android 15,
which deletes it; Android 15 keeps it working. A credential whose key is gone or
permanently invalidated or corrupted is reported as needing to be saved again (naming the
removed screen lock when that is the cause). A credential that fails its
integrity check is reported as damaged. Any other Keystore refusal, including
one that wants a fresh authentication, is reported as possibly temporary rather
than as a lost key.

Optional biometric unlock stores the vault's data key wrapped by an Android
Keystore key requiring strong biometric authentication for each use and an
unlocked device, backed by StrongBox where the phone has one. The prompt
uses a CryptoObject; authentication authorizes the decryption itself. The wrapped
material names its vault ID, opens only that vault through the vault's own key
block, and is stale after a data-key rotation; the app also retires it after an
in-app credential change. It is not
synchronized, and biometric enrollment changes invalidate its protecting key.
The original password or external key remains necessary for recovery and new
devices. A phone enrolled this way can unlock without presenting the external
key file again, which is the intended opt-in convenience policy.

The Android system controls access to the autofill and credential-provider
services. On top of that, the app serves only callers on its device-local allow
list (package name bound to the signing certificates seen when the app first
asked); every other caller receives no datasets, save prompts or credential
entries, and the final credential request is checked again after unlock.
Changing the list requires unlocking the vault. Browser-delegated origins require a matching release certificate in
the bundled privileged-browser allowlist. Native password entries bind to the
app package and signing certificate. Native passkey requests additionally require
a matching Digital Asset Link served over HTTPS by the relying party. An
allowed app that is not a trusted browser may autofill logins for the HTTPS
website its web content (such as a WebView sign-in page) reports. This is the
owner's choice in allowing the app: such an app controls that content and can
read filled values, so it can obtain any website login the person chooses to
fill there. Its drawn address bars are ignored and the site matches by hostname
only. Ambiguous origins are rejected. The adapter obtains the final credential
request from Android before consent and signing, rather than trusting an earlier
query or a page-supplied origin.

Legacy Android autofill omits website ports. A matching native browser address
bar can supply the full origin. In release-signed Chrome without that evidence,
the explicitly approved fallback matches the exact HTTPS hostname and requires
an explicit account/saved-address choice; saved nonstandard ports are shown.
It cannot verify the current page port. Wildcard, parent, sibling, and lookalike
hosts do not match in this fallback. HTML URL attributes never establish trust,
and other browsers without full native origin evidence are rejected. Rust still
checks the chosen saved origin before releasing its secret. Conflicting native
address evidence is rejected, and invisible form fields are ignored. Hostname-mode
saves ask the person to check the address/port and prevent updates from silently
moving an existing login to a different port; Credential Manager and desktop
origin checks are unchanged.

Only a completed autofill handoff can retain a memory-only grant for the same
caller/site, for up to five minutes between completed fills, also bounded by
vault inactivity. Another caller/site, cancellation, opening management,
screen-off, explicit lock, or process restart revokes it. Each step requires an
explicit account choice. Inline suggestions hold authentication actions and null
field values until selected; the selected account, vault and origin are checked
again. Passkey/provider requests require fresh authentication. TOTP autofill is
site-matched and uses a fresh code; automatic filling never consumes HOTP.

Mobile copy actions mark clipboard contents sensitive and clear them on a
best-effort ownership-checked timer, shortened by code expiry. Clipboard history
and copies made by other software remain outside that cleanup guarantee.

Passkey private keys use the existing encrypted vault's reserved secret field
`pm.passkey.v1`. Portable JSON therefore includes signing keys and must be handled
as plaintext secrets; encrypted backups include them as encrypted data. CSV
export refuses passkeys to prevent silent key loss. The initial authenticator
supports ES256, discoverable credentials, no identifying attestation, and zero
signature counters for credentials eligible for synchronization. It sets backup
eligibility without claiming that a backup has completed. Direct credential
exchange, PRF/largeBlob extensions, hardware attestation, and cross-device QR
authentication are outside this initial adapter. Related-origin requests and
roaming/security-key operation are also unsupported; there is no claim of FIDO
certification. Android passkeys set UP/UV/BE flags, without asserting backup
completion. Deleting their item uses the normal encrypted-trash policy.

In desktop browsers, a page-world script wraps `navigator.credentials` in
top-level HTTPS documents. The page can call, replace, or observe that wrapper,
so it is untrusted: the background takes the origin, frame, and document from
browser sender metadata, the vault validates the relying-party ID against that
origin, and every registration or sign-in needs a click in an extension window
that names the site. Sign-in choices list only passkeys whose relying party
matches the origin, the selection carries its unlock session and item revision,
and the request is cancelled if the tab has navigated to another site.
The vault reports WebAuthn user verification only after the person confirms that
site in the desktop app or CLI with the master password (checked against the
unlocked session's key without reading the vault file) or this device's passkey
PIN. The browser never carries the secret: the service holds the browser's request
until the desktop answer, then issues a random one-time token bound to that site
and unlock session, valid for 60 seconds, and only redeeming it sets the flag.
Otherwise the vault reports user presence only, and requests that require
verification are refused. Wrong PINs share the unlock slowdown. The PIN is stored
as a keyed check value in `passkey-pins.json` in the data directory, keyed by a
subkey of the vault's data key, so the file alone does not allow offline
guessing; rotating the data key retires it (a credential change keeps it). Any process of the
same user that knows the master password or PIN could also answer a request, as
with the SSH agent's confirmations. On Android every passkey
operation follows a fresh unlock or biometric check, so verification is reported
there.
Conditional (autofill) requests, cross-platform or security-key hints, other
algorithms, and unsupported extensions stay with the browser's own WebAuthn, as
does any request the person declines with **Use another passkey provider**.

Locking clears sensitive Android views and invalidates UI callbacks immediately.
Screen-off, backgrounding and inactivity request a lock, except the bounded
completed-autofill grant above. A native cancellation flag bypasses the JNI
mutex, interrupts pending network waits, and is checked between audit entries;
the serialized owner clears its session when control returns. An in-progress
KDF or filesystem commit still reaches a safe boundary before native keys are
dropped. A remote action may already have completed when cancellation arrives;
inspect its outcome before retrying. Navigation also discards stale screen
callbacks without granting another screen their results. Rust
request/response buffers are wiped where owned. Key material (typed master and
backup passwords, key files, biometric material) never becomes a JVM string:
it is read from the field into a char array, encoded to UTF-8 bytes, passed to
Rust as a byte array, and every array is wiped afterwards, as is the field's
buffer. Secret fields keep no undo history (which would store typed and
replaced text as strings) and ask the keyboard not to learn from them. A key
file chosen before a reauthentication belongs to that pending operation and is
wiped if it is cancelled or abandoned. Copies the keyboard or the platform text
widgets keep, and other secrets that do cross as JSON strings (item fields, the
sync credential), remain subject to garbage collection. A compromised phone OS
or app process is outside this protection boundary, just as a compromised
desktop process is for the desktop client. Use a privately signed release build for long-term use;
debuggable APKs are development artifacts.

Mobile document transfers are bounded to 16 MiB and use byte/stream APIs through
Android's system picker. Complete encrypted backups preserve passkeys, history,
trash and authenticators. Portable JSON and CSV exports are plaintext and require
explicit consent; no plaintext staging files are written in app storage. File
picker returns reauthenticate before unlocked exports. Import approval binds the
file digest, duplicate policy and local revision and is invalidated by locking.
Rekey/deletion require an original-credential unlock, and rekey saves an
encrypted recovery copy before replacement. Sync is opt-in for every vault on
every client, including recovery and comparison copies.

Recovery copies (Android's rekey copy, and the `recovery-local-`,
`recovery-cloud-` and `recovery-credentials-` copies sync and conflict resolution
keep, named with the vault ID) **keep the password
or key file they were saved under usable until they are deleted**, including an
older password that was changed because it leaked. Delete them once they are no
longer needed: Android **Delete recovery copies**, desktop Sync settings, or
`pm sync recovery-copies --delete`. Every sync reply repeats a notice that lists
the sync copies opening with credentials the vault no longer uses, until the
person dismisses it or deletes them. The notice is computed from the copies
themselves, so a lost reply or a crash cannot suppress it. The deletion is retryable and reports success
only after the vault directory is fsynced (a no-op on Windows). Rotating the data
key does not reach them either.

See [the mobile acceptance checklist](docs/mobile-implementation.md) for tested
behavior and the physical-phone checks still required before a release claim.
