# Contributor guide

[Back to README](../README.md) · [User guide](user-guide.md) · [Documentation index](README.md)

- [Architecture](#architecture)
- [Testing and coverage](#testing)
- [Android development](#android-development)
- [Releases](#releases)
- [Development and generated artifacts](#development)

## Architecture

- `src/main.rs` - CLI initialization and dispatch to the desktop app or `crates/pm-cli`
- `crates/pm-cli/src/` - CLI output settings, local commands, and conversion to server requests
- `crates/pm-desktop/src/gui/` - Iced desktop client, asynchronous server adapter, editor state, and native widgets
- `crates/pm-desktop/src/gui/connection.rs`, `editor.rs`, `generator.rs`, and `cloud.rs` - Desktop component state and event handlers; shared request sequencing stays in `App`
- `crates/pm-desktop/src/gui/workflows/forms.rs` - Tool form inputs, separate from results, confirmation, and watch lifetimes
- `crates/pm-desktop/src/gui/settings.rs` - Complete configuration form, input validation, and edits relative to its loaded settings
- `crates/pm-service/src/desktop.rs` - Linux application-menu launcher installation for the same executable
- `crates/pm-service/src/server.rs` and `crates/pm-service/src/server/` - Authenticated connections, a bounded vault worker, command handling, and external effects
- `crates/pm-client/src/client.rs` and `crates/pm-client/src/client/transport.rs` - Authenticated Result-returning client with explicit connection settings
- `crates/pm-client/src/client/presentation.rs` - Human-readable rendering of typed response records
- `crates/pm-bridge/` - `pm-bridge`, the browser's native-messaging host: one process per extension multiplexing every request and pushed status (see "Native bridge")
- `crates/pm-service/src/native_messaging.rs` - Browser registration of the bridge (manifests, Windows registry, the host link or copy)
- `crates/pm-core/src/vault.rs` and `crates/pm-core/src/vault/` - Complete item aggregates, staged mutations, import/export, and versioned document storage
- `crates/pm-core/src/vault/mobile.rs` and `mobile_tools.rs` - In-process mobile operations, settings, sync, recovery, and byte-based document workflows
- `crates/pm-core/src/passkey.rs` - ES256 WebAuthn construction and encrypted passkey-field validation
- `crates/pm-mobile/` - JNI adapter and cancellation signal over the shared Rust vault library
- `android/` - Native Kotlin app, secure autofill sheet, Android 14+ credential provider, Keystore integration, and isolated device fixtures
- `crates/pm-contracts/src/secret.rs` - Redacted secret fields that wipe their contents on drop
- `crates/pm-core/src/encryption.rs` - Encryption/decryption utilities
- `crates/pm-core/src/password.rs` - Password generation and strength checking
- `crates/pm-service/src/cli.rs` - CLI argument parsing
- `crates/pm-core/src/config.rs` - Configuration management
- `crates/pm-core/src/cloud.rs` - Encrypted cloud transport, device credentials, and local sync checkpoints
- `crates/pm-service/src/server/cloud.rs` - Automatic sync and the waiting cloud download outside the vault owner queue
- `crates/pm-core/src/vault/sync.rs` - Authenticated application of downloaded snapshots on the vault owner
- `crates/pm-core/src/vault/sync_delta.rs` - Encrypted, hash-chained delta records and the sealed local sync base ([docs/sync-deltas.md](sync-deltas.md))
- `crates/pm-core/src/cloud/engine.rs` - The one sync engine every client runs (desktop service and Android): opt-in binding, conditional upload/download, and conflict review
- `crates/pm-core/src/vault/conflicts.rs` - Field-level comparison and merging of a local and cloud vault for conflict resolution
- `crates/pm-core/src/vault/item_rules.rs` - Item rules shared by create, edit, import and restore: shape limits, the reserved passkey field, and duplicate identity (name, username, primary website)
- `sync-server/` - Independent Go snapshot server, device enrollment, free-disk floor and vault limits, and Linux service unit; `index.go` keeps the in-memory vault index, `storage.go` admits uploads against free space, and `delta_store.go` stores opaque delta chains
- `crates/pm-core/src/http.rs` - The one outbound HTTP policy (no redirects, bounded connects, product user agent) and size-bounded body reader used by cloud sync, Duo, and breach checks
- `crates/pm-contracts/src/generator.rs` and `autofill.rs` - Password generator limits/defaults and login, one-time-code, card/identity field rules shared by the CLI, desktop, Android, and (through the generated `extension/shared_rules.js`) the browser extension
- `crates/pm-core/src/clipboard.rs` - Clipboard operations
- `crates/pm-platform/src/file.rs` - Paths, vault discovery, private permissions, and atomic file writes
- `crates/pm-contracts/src/protocol.rs` and `crates/pm-contracts/src/protocol/` - Versioned typed requests, responses, receipts, and shared browser command policies
- `src/lib.rs` - Facade re-exporting `pm-service` as `password_manager::` for the integration tests, examples, and fuzz harness
- `docs/commands.html` - Browser-friendly CLI reference generated from Clap metadata
- `docs/commands.template.html` - Static layout used by the command-reference generator
- `extension/` - Browser extension (Chrome/Chromium, plus a generated Firefox build from `scripts/package_extension.cjs --browser firefox`); `ui_transport.js` shares window messaging and reports failures without retrying mutations

The extension popup asks the worker once (`popupOpen`) for status, pending
operations, and the active tab's logins; the worker starts the tab lookup and
listing with the status request unless the vault is already known to be
unavailable, and each listing stays bound to the session that answered it. A view
that starts the `statusEvents` subscription takes its first record as the status
instead of sending a separate request. After the last extension view closes, the
native port and subscription stay open for 10 seconds (one idle `pm-bridge`
process per extension instance); an idle port sends nothing, so it never extends
the vault's inactivity timeout. The picker ranks with keys prepared once per
listing and renders only the rows near its visible part (`picker_state.js`
geometry); long popup site lists show 50 logins at a time. Browser listings
are paged on the server (see [Browser listings](#browser-listings)).

[Simplified boundaries](#simplified-boundaries) summarizes how the domain,
protocol, and session layers divide responsibilities.

For cloud-sync changes, run `go test -race ./...` and `go vet ./...` in
`sync-server/`. After building `pm`, run `python3 scripts/test_cloud_sync.py`
from the repository root to exercise two isolated clients against the actual Go
server. This test uses temporary profiles and loopback ports. See
[cloud sync](cloud-sync.md) for setup, protocol behavior, and current limitations.

The default `desktop` feature includes Iced 0.14 with its software renderer and
X11/Wayland support. A [local renderer patch](../vendor/patches/iced_tiny_skia/README.md)
fixes stale pixels along fractional scrollable edges. `cargo run --locked` opens
the GUI; append a command after `--` to use the CLI. `--no-default-features` builds
the CLI/server without GUI dependencies, including for the fuzz package. CLI
parsing, native messaging, dynamic completions, and clipboard helpers run without
initializing Iced.

The [font database bridge](../vendor/fontdb-compat/README.md) uses maintained
fontdb 0.24 behind Cosmic Text's compatible 0.23 API. The
[window integration patch](../vendor/patches/iced_winit/README.md) selects Crossfont
for decorated Wayland titlebars, removing the unmaintained ttf-parser dependency.
Linux desktop builds require pkg-config and Fontconfig/FreeType development
packages (`sudo apt-get install pkg-config libfontconfig1-dev libfreetype6-dev`
on Debian/Ubuntu). CLI-only builds exclude these desktop dependencies.

The Rust workspace separates reusable contracts and client infrastructure:

- `pm-contracts` owns command/response types, secret wrappers, generated native
  contracts, authenticated wire records, and the terminal-safe escaping of
  untrusted text (`terminal`). It has no storage, HTTP, or GUI
  implementation. Its optional `cli` feature supplies Clap enum adapters only.
- `pm-platform` owns filesystem paths/permissions and the clipboard helper.
  Clipboard integration is an optional feature enabled by the application;
  client-only builds do not enable it.
- `pm-client` owns authenticated connections and terminal rendering. It depends
  on the contracts and filesystem adapters, without loading vault storage,
  password-strength analysis, HTTP services, the clipboard backend, or Iced.
- `pm-core` is the vault core: items and persistence, encryption, cloud sync,
  Duo, password generation and strength, configuration, the outbound HTTP
  policy, and the host-neutral operations layer (`operations`, `cloud::engine`)
  that both the desktop service and Android run. It re-exports the extracted
  crates under their historical module names (`file`, `protocol`, `secret`,
  `terminal`, `types`). It has no CLI parsing, terminal prompts, local client
  transport, local server, or renderer: front ends pass credentials in as
  values, and `scripts/check_dependency_boundaries.py` rejects `pm-client`,
  `rpassword`, Clap and the service layers in its (and `pm-mobile`'s) tree.
  Its `fixtures` feature, enabled only as a `pm-service` dev-dependency, lets
  the service's tests build vaults directly and inject write faults; `cargo
  build` never enables it, so shipped binaries do not contain them.
- `pm-service` is the desktop service: the authenticated local server and vault
  owner, browser bridge registration, Clap command definitions, the command
  reference, and desktop integration shared by the CLI and the app (launcher
  installation, Duo alerts). It re-exports the `pm-core` modules, so
  `pm_service::vault` is `pm_core::vault`, and `pm-client` as `client`.
- `pm-desktop` is the Iced app (`gui::run`). It reaches the vault only through
  `AuthenticatedClient` and the shared types; flow tests start a real service
  in-process.
- `pm-cli` is the CLI command dispatch (output, hidden terminal and
  `--password-stdin` prompts in `prompt`, local commands, and conversion to
  server requests). It depends on `pm-service` and never on the
  desktop app, so a desktop edit doesn't rebuild it, and after a core or
  service change it builds in parallel with `pm-desktop`.
- `password_manager` (the root package) is the `pm` executable: a thin
  `src/main.rs` over `pm-cli`, with `pm-desktop` behind the default `desktop`
  feature. Its library only re-exports `pm-service` under the historical
  `password_manager::` paths for the integration tests, examples, and fuzz
  targets.
- `pm-mobile` builds the JNI shared library on `pm-core` alone, so the
  service, CLI, and desktop crates never reach Android. Android owns a separate in-process `MobileVault`; it does
  not use `AuthenticatedClient` or run the desktop daemon on the phone.
  Requests are JSON. File content (imports, restores, attachments, exports,
  backups, snapshots) crosses as raw bytes through `NativeBridge.requestBytes`;
  the plain `call` entry point still accepts and returns it as base64url `data`.
  Key material never appears in JSON: master and backup passwords (as UTF-8,
  read from the field with `KeyMaterial`, never as a `String`), key files and
  biometric material travel only as `requestBytes`' separate `key` byte array, with
  a `credential` field (`password` or `key_file`) where the kind matters. Key
  material Rust returns (`biometric_material`, `new_key_file`) comes back as the
  reply content, and the text `call` path refuses every request that takes or
  returns it. Kotlin wipes each key array once sent (`Vault.requestWithKey`,
  `keyTask`), whether the work ran or was dropped.

Exercise the extracted components with:

```sh
cargo test --locked -p pm-contracts -p pm-client -p pm-platform --features pm-platform/clipboard
```

The main validator runs them separately, and `python3 scripts/check_dependency_boundaries.py`
guards the layering: the client crates load no vault or service code, `pm-core`
and `pm-mobile` load no service, Clap, or renderer, and `pm-service` loads no
renderer. Build packages separately when checking
these boundaries: Cargo unifies features selected within one invocation. The root
application's CLI and clipboard features are intentionally absent from standalone
client builds, even though all packages share the workspace lockfile. The application
and extracted crates inherit their version from `[workspace.package]`, so status
responses continue to report the application release version.

AccessKit uses its Tokio backend rather than the separate async-executor stack.
Duo enrollment uses asynchronous Reqwest, as do push, sync, and breach lookups;
RSA enrollment-key generation runs on Tokio's blocking pool. Enrollment retains
its shared deadline, redirect validation, bounded responses, and the unlocked
session/item revision checks before persisting results.

Iced's editing clipboard and the service's headless clipboard owner remain distinct:
the latter must work without a window and preserve delayed clearing and process
lifetime behavior. Extracting it makes this dependency optional for reusable clients
without replacing platform behavior or adding helper-program requirements.

The Tokio CLI runtime is created only for CLI dispatch, leaving Iced's event
loop on the main thread. Windows keeps the console subsystem for CLI and native
messaging I/O; GUI dispatch releases an automatically created console only when
no other process shares it, preserving existing command prompts.

The desktop GUI calls `AuthenticatedClient` from blocking workers dispatched
through Iced tasks, over one shared persistent channel (see [Persistent
channels](#persistent-channels)). It never owns a second decrypted vault. An
unlock fetches the status and the first list page in the same worker, both at
once over the channel, and the app applies the three replies in order as one
message (`Reply::Bootstrap`), so the first page appears after one pass of the
event loop instead of three; the rest of the list follows in the background as
before. A running server pushes status over an authenticated `StatusEvents`
subscription: each record (lock state, session, revision, warnings; never item
data) triggers the ordinary status request, and polling drops to a 30-second
safety check. Each
server accepts eight subscribers; older or busy servers refuse and the GUI keeps
two-second polling. Neither pushed nor polled status extends inactivity; session
changes clear selections and editor state. Reads, copies, and edits bind to the
selected unlock session, and item writes include the reviewed revision. Late
responses from before an explicit lock are ignored. Mutation IDs are recorded
privately under `desktop-operations/` before sending; uncertain outcomes block
further mutations until reviewed, including after GUI restart. Journal records
contain only random operation IDs.

The GUI workflows module prepares typed requests, confirmation snapshots, and
reports for recovery, file operations, authenticators, search, and browser
integration. Offline discovery and read-only settings refresh are independent of
server status. Three-way settings refresh preserves dirty form fields; operations
that use clipboard/default generation policy reread configuration before dispatch.
Confirmation snapshots retain the reviewed command, session, and
item revision; input edits cancel them and dropped snapshots wipe command
secrets. TOTP/Duo refresh yields to status polling and never extends unlock.
TOTP stops on focus loss; passive Duo request polling continues while switching
to the browser or other tabs, using a captured item/session/revision target. TOTP
watch copies only newly observed codes through a tracked clipboard mutation; these
completions must not be canceled as passive reads. Locking or endpoint changes stop
both watches. An unexpired Duo request pauses automatic polling so the reviewed
snapshot and decision controls cannot disappear on a later empty response. Explicit
fetch, successful response, or expiry releases that pause; server status polling
continues and decisions still revalidate the request remotely. Duo requests have
their own item-scoped result cache beside the fetch and decision controls;
OTP results and other reports do not overwrite it. A separate reveal epoch
suppresses late secret replies without discarding mutation receipts (including
HOTP counter updates). Hidden field drafts preserve redacted values unless
explicitly replaced.

`crates/pm-desktop/src/gui/flow_tests.rs` drives the real desktop app through whole flows without
a window: create a vault, add and find items, edit, lock and unlock, trash and
undo, save settings, and an edit that races another client. Each flow re-runs
the test binary as a child process with a temporary home, config and data
directory, and starts the real server inside it. Buttons are clicked by their
label through the rendered view, so a missing or disabled control fails the
flow. Every task the app returns, including its server requests, runs to
completion. To add a flow, use `Flow::start`, `click`, `send`, `expect_shows`,
and wrap the test body in `sandboxed`.

For desktop changes, run `cargo test --locked -p pm-desktop` and the CLI integration
tests in addition to shared validation. Manually check create/unlock, list/search,
editing, timed reveal, copy cleanup, external locking, and GUI close/reopen while
the server remains up. Native widget state, keyboard/IME behavior, accessibility,
and compositor integration require platform testing; browser tests do not exercise
the Iced window.

For short edit/test cycles, run the affected crate first. Each crate builds
and tests only itself and what it depends on, so a vault test does not compile
the server or the GUI, and a server or CLI edit does not recompile the vault:

```bash
cargo test --locked -p pm-core --lib vault::test::normalized_search
cargo test --locked -p pm-service --lib server::approvals
cargo test --locked -p pm-cli --lib
cargo test --locked -p pm-desktop --lib gui::presentation::tests
node --test extension/background_native.test.js
```

The application's crates are `pm-core` (vault, crypto, sync, configuration),
`pm-service` (local server, bridge registration, CLI definitions), `pm-cli` (CLI
dispatch), `pm-desktop` (Iced app), `pm-bridge` (the browser's native host), and
the root package (the `pm` and `pm-bridge` executables).
The CLI and the GUI do not depend on each other, so a GUI edit rebuilds only
`pm-desktop` and relinks `pm`. The root package is the only default workspace
member, so `cargo test` alone runs just
the executable's tests and the integration tests; `npm run validate -- rust`
runs all of them. `python3 scripts/measure_build_times.py` times these loops
(one-file edits per crate, clean builds) on the current machine.

Linking is a large part of each rebuild. On Windows, `npm run validate` links
debug and test builds with the toolchain's bundled `rust-lld` (an edit followed
by `cargo build --bin pm` took 3.7 s instead of 4.0 s, and a `pm-desktop` test
rebuild 3.4 s instead of 4.1 s). Release packaging keeps `link.exe`. To use it
for direct cargo commands too, set it in your PowerShell profile (the first
build after switching relinks everything):

```powershell
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = "rust-lld.exe"
```

Linux x86-64 already links with rustc's bundled `rust-lld`, so the project
sets no linker there.

Use a test-name prefix to select related cases. The direct Node command is a
fast unit-only iteration; `npm run test:extension:coverage` also checks generated
bundles and coverage gates. Run `npm run validate` once the changes are stable,
plus the browser/cloud/native checks appropriate to the change.

### CI suite selection and merged PRs

CI runs on pull requests and pushes to `main`; feature-branch pushes do not
start a second run. A planner selects whole suites from the complete Git diff,
including deletions and both sides of renames:

- Top-level README/security documentation and Markdown under `docs/`, `vendor/`,
  `fuzz/`, and `sync-server/` skip application suites. Other paths follow the
  planner's conservative rules; for example, `assets/` selects Rust and an
  unrecognized path selects all suites. Generated command references run Rust
  validation. The separate Android workflow has its own path filters.
- Desktop app (`crates/pm-desktop/`) and `assets/` changes run Rust tests,
  coverage, and platform checks only: the CLI used by browser, cloud, and fuzz
  jobs is built without the desktop crate. The Android workflow runs only for
  `android/`, `pm-core`, and the small `pm-*` crates, since `pm-mobile` cannot
  reach `src/`, `pm-service`, or `pm-desktop`.
- Source changes in `crates/` select Rust, browser, cloud, and fuzz checks;
  a crate manifest also selects the dependency audit.
- Shared Rust and vendor changes also run browser, cloud, and fuzz integration
  checks. Integration tests and the planner's explicit list of audited Rust test
  modules select Rust only; new source paths keep the conservative fallback.
- Kotlin-only changes run the existing Android operation-name contract test in
  an independent headless job. Android builds keep their separate path filters.
- Extension changes run extension validation and browser integration. Dedicated
  unit-test files and their test harness select extension validation only. Generated
  command-contract changes also run Rust consistency checks.
- Go server changes run cloud validation and the two-device integration test.
- Dependency manifests/lockfiles run the affected suites and dependency audits.
  Root Cargo changes select all suites.
- Workflow/planner changes and unknown inputs select all suites. A missing Git
  diff also falls back to all suites.

`npm run validate` still runs the complete local validation. CI splits it into
`npm run validate -- rust` on each platform and
`npm run validate -- extension` once on Linux. The Linux leg sets
`PM_RUST_COVERAGE_LCOV` so its all-features test run is instrumented and
enforces the Rust coverage gate in the same build; the macOS leg also checks the
Intel target. One job builds the CLI and bridge with `--no-default-features`
(without the desktop renderer) and hands `target/debug/pm` and
`target/debug/pm-bridge` to the cloud-sync and browser integration jobs.

The planner checks out only the commit and its parents: for a PR it diffs
GitHub's test merge against the base parent, and for a push it fetches the
previous head by ID if needed. The planner's own tests run only when
`.github/` or `scripts/ci/` changes (or on full runs).

A successful PR workflow uploads the exact checked-out Git tree as a small
artifact. A push to `main` reuses that result only for a merged PR from this
repository, in the same workflow, with a successful run, an identical tree, and proof that all suites needed
for the main-branch diff actually passed.
This works across merge and squash commits even though their commit IDs differ.
Each workflow verifies its own result independently. Missing/expired artifacts,
API errors, direct pushes, changed merge results, and unfinished/failed PR runs
run the selected checks normally. Proof artifacts expire after 14 days.

The lightweight planner and final result jobs still run after merging; expensive
suites are skipped when reuse is verified. The planner's job summary links the
reused PR run or lists the selected suites. `CI result`, `Security result`, and
`Fuzz result` reject failures, cancellations, and unexpectedly skipped selected
jobs; these are the stable checks to require if branch protection is enabled.
Branch protection itself does not deduplicate tests. Earlier main-branch runs
are allowed to finish so later pushes cannot cancel validation of direct pushes.

Weekly full runs bypass selection and reuse to catch selection gaps and refresh
shared caches on `main`. Manual workflow dispatch also runs all suites. PRs
restore these shared Rust caches and may save isolated merge-ref caches for later
updates of the same PR. Main builds also warm the Rust tests, configuration, Intel,
CLI, and fuzz caches after toolchain/manifests/profiles or CI changes, even when an
identical-tree PR proof is reusable. Every Rust cache restore reports its exact
hit or miss/partial restore in the job summary.

The dev/test profiles optimize Argon2, Blake2, and zxcvbn while leaving application
debug information intact. This adds a one-time dependency compilation cost but
avoids repeatedly running cryptographic and strength-estimation loops without
optimization. Production KDF parameters and release optimization are unchanged.
Platform tests, Clippy/CLI configuration checks, and the Intel macOS target check
run in parallel after planning. `node scripts/validate.cjs rust-tests` and
`rust-checks` select those Rust lanes; `rust` runs both. Full `npm run validate`
runs extension validation concurrently with Rust and reports either lane's failure.
Coverage builds persist under `target/coverage` (or `$CARGO_TARGET_DIR/coverage`);
only profiling counters are reset between runs, preserving compiled artifacts.
`iced_runtime` is enabled by `desktop`, so headless test builds omit it while GUI
flow tests still run in the desktop lane.

Mock browser tests start after planning; real-stack and passkey tests wait for
the CLI artifact. Their raw coverage is merged before the existing coverage gate.
Chromium downloads are cached against the Playwright lockfile version. Browser
tests use four workers in CI and two locally, with separate profiles and vaults.
Extended flows share fixtures only within independent serial domain groups;
use `npm run test:e2e -- --workers=1` to diagnose an ordering/resource issue.

The desktop build also enables the local AccessKit bridge in
[`iced_winit`](../vendor/patches/iced_winit/README.md), with semantic widget metadata
from the local core/widget patches. Protected inputs omit their contents from
the accessibility tree. The Unix adapter uses the AT-SPI `IsEnabled` property
for compatibility with AT-SPI 2.62.1. This integration needs native validation;
compilation and a semantic tree do not demonstrate complete Orca usability.

The Linux protocol helpers are local zbus 6 ports so the desktop does not bring
back the abandoned standalone zvariant/zbus_names implementations. The protocol
and XML helper crates are workspace members for their upstream tests; the
application remains the default workspace member. `npm run validate` runs those
tests on Linux along with the Unix adapter's wire-signature and serialization
checks. The actual DBus codec/transport and XML parser remain maintained
registry dependencies checked by the dependency audit.

On Linux with Orca, GTK3, PyGObject, AT-SPI, and DBus installed, run
`python scripts/test_gui_accessibility.py` after building. The smoke check uses
private profiles and buses, a GTK reference control, and the real desktop app.
It checks named controls, a button action, protected input focus, and, on Wayland
with `wtype`, typing and Tab navigation (the script finds the focused window
through `hyprctl`, so this part currently needs Hyprland). `--output DIR` retains diagnostic
evidence; `--orca-runtime DIR` accepts an extracted user-local Orca installation.
For repeatable native X11 checks without desktop focus changes, supply
`--xvfb /path/to/Xvfb`; this also needs `xdotool`. The extended check requires
Orca to announce the protected field and saved-settings feedback, exercises
dropdown selection, and checks that keyboard focus scrolls into view at 480px.
It also attempts multiline note input, line navigation, caret movement, and text
selection in a temporary synthetic vault. Inspect `result.json` for the completed
checks and failure phase; a partial run does not certify native accessibility.
Use `--scale 130` to repeat the checks with enlarged controls. On X11, the
check also clicks a control at its exported accessible bounds to verify that
physical pointer coordinates agree with accessibility coordinates.
The script never examines personal vaults or other applications' control trees.
Full spoken-output quality, editing, scrolling, menus, and IME checks remain part
of the native acceptance review.

The GUI tests also exercise the real Iced software renderer without opening a
window or reading personal vaults. `scripts/gui_screenshots.py` exports every
rendered screen (several sizes, scales and themes) as PNGs and writes a gallery
page. Given a baseline revision, it renders that revision the same way and shows
the changed screens side by side with diff images, exiting 1 when any screen
changed:

```bash
python3 scripts/gui_screenshots.py                    # target/gui-screenshots/index.html
python3 scripts/gui_screenshots.py --baseline main    # what changed visually since main
```

Baselines are rendered on the same machine rather than committed. Text uses the
bundled fonts, so renders match across machines except for characters drawn
from a system fallback font (the fixtures' emoji, list check marks and stars). For
raw PPM files, set `PM_GUI_REVIEW_DIR=/absolute/path` when running
`cargo test --locked -p pm-desktop --lib gui::render_tests`.

These checks cover minimum windows, enlargement, themes, long content, recovery
banners, and bounded large-vault lists. They verify widget layout and rendering;
they do not verify native window events, IME, file dialogs, or screen-reader support.

The key-file chooser uses `rfd`. It creates the parented picker on Iced's window
thread so AppKit calls stay on the main thread, then awaits the result in a task.
Windows uses its native file dialog; macOS uses an AppKit sheet. Linux needs
`libdbus-1.so.3`, `xdg-desktop-portal`, and a portal backend providing FileChooser
(such as the GTK or KDE backend); a Wayland-only backend may need one of these
alongside it. The path can also be entered manually. The CLI-only build excludes
the dialog dependency. Selection fills the unlock path without reading the key
or unlocking automatically.

CI validates the default desktop build on Linux, Windows, and macOS, checks a
CLI-only build on each platform, and checks the Intel macOS target from the
independent Apple Silicon job. Relevant pull requests and pushes to `main` select these suites;
feature-branch pushes alone do not trigger them. Native visual
and file-dialog smoke tests still need a desktop session on each OS.

Vault IDs identify files; credentials authenticate the selected vault. When there
is one vault, `pm unlock` selects it. With multiple vaults, use `--vault-file ID`
or set `pm config --default-vault ID`. Independent vaults can share a credential.
The internal protocol and vault document formats changed during development;
older binaries and vault files need a verified portable export/import using the
original binary. Upgrade the CLI, bridge and extension together. Future
runtime compatibility uses protocol versions rather than matching package versions.

### Patched dependencies

Every crate under `vendor/` except the `fontdb-compat` re-export is a pinned
crates.io release plus a series of functional patches in `vendor/patches/<crate>/`
([vendor/README.md](../vendor/README.md)). The generated trees are checked in, so
builds need no extra step; `node scripts/validate.cjs rust-checks` (and so CI on
every platform) runs `python3 scripts/vendor_crates.py check`, which rebuilds
each tree from upstream and its patches and fails on any difference. To change a
patched crate, edit `vendor/<crate>/`, then run
`python3 scripts/vendor_crates.py record <crate> <name>` to save the edit as the
next patch and describe it in that crate's `vendor/patches/<crate>/README.md`. To
upgrade, change the version and checksum in `vendor/upstream.toml` and run
`python3 scripts/vendor_crates.py sync`, then fix or drop patches that no longer
apply. `rustfmt` is disabled below `vendor/` so upstream formatting survives
`cargo fmt`.

`Cargo.lock` lists patched crates as path packages, which RustSec advisories
never match. The Security workflow therefore also runs
`python3 scripts/vendor_crates.py audit --deny warnings`, which audits the
upstream releases named in `vendor/upstream.toml`. If a dependency update moves
past a pinned version, Cargo silently builds the unpatched registry crate and
records `[[patch.unused]]` in `Cargo.lock`; `npm run validate` fails in that case.

## Testing

Run Rust and extension unit checks from the repository root:

```bash
cargo fmt --all -- --check
cargo test --locked --all-features -p password_manager -p pm-core -p pm-service -p pm-cli -p pm-desktop
cargo clippy --locked --all-targets --all-features -p password_manager -p pm-core -p pm-service -p pm-cli -p pm-desktop -- -D warnings
npm ci
npm run test:extension
npm run test:extension:coverage
```

The shared validation command used by both CI and release packaging runs the
checks above, verifies the generated command reference, and checks every
extension script's syntax. The command-reference check reuses the all-features
executable built for the Rust integration tests:

```bash
npm ci
npm run validate
```

The extension coverage and shared validation commands require Node.js 26.7 or
newer; every CI, security and release job uses Node 26.

`rust-toolchain.toml` pins the stable Rust release (with clippy, rustfmt, and the
LLVM tools coverage needs) that CI and releases install, and rustup selects it
automatically in this repository. Fuzzing overrides it with its own nightly.
Bump the pin deliberately in its own change.
Extension unit coverage enforces individual thresholds for the background
services, including native request and pending-credential lifecycles.

Browser tests run headlessly by default, so they do not open desktop windows or
take focus and do not require a graphical session. The
real bridge/server integration test runs on Linux and requires the binaries
at `target/debug/pm` and `target/debug/pm-bridge`; it is skipped if either is missing. Set up and run on
Linux with:

```bash
cargo build --locked
npx playwright install --with-deps chromium
npm run test:e2e:coverage
# To watch the browser while debugging (requires a graphical session):
PM_E2E_HEADED=1 npm run test:e2e
```

The coverage command writes reports under `test-results/e2e-coverage`; use
`npm run test:e2e` to run without coverage collection. Browser tests use temporary
profiles and synthetic vaults. Most fixtures enable HTTP in a temporary extension
copy; production injection remains HTTPS-only.

`extension/e2e/forms/` is a set of real-world form patterns: framework fields,
identifier-first sign-in, signup and password changes, shadow DOM, iframes,
decoys, redrawn forms and checkout. Each field is marked with the in-page buttons
it should get, and `form_corpus.spec.cjs` checks both the buttons and their
placement with the real extension. To add a regression, save a minimal page there
and run `npx playwright test form_corpus`. See
[forms/README.md](../extension/e2e/forms/README.md).

### CLI transcripts

`tests/transcripts/*.txt` are scripts of `pm` commands with their expected exit
code and output, run in isolated sandboxes by `cargo test --test cli_transcripts`.
To record new or changed output, run
`PM_BLESS=1 cargo test --test cli_transcripts`, then review the diff and replace
volatile values with `[..]`. The same test target fails when a subcommand has no
transcript, listing the remaining gaps in `tests/transcripts/UNCOVERED`. See
[the format](../tests/transcripts/README.md).

For Rust coverage, install the coverage runner first (the pinned toolchain
already includes the LLVM tools). Either run it directly, or let the shared
validation instrument its own test run and write an lcov report, as CI does on
Linux:

```bash
cargo install cargo-llvm-cov --locked
cargo llvm-cov --locked --all-features -p password_manager -p pm-core -p pm-service -p pm-cli -p pm-desktop -p pm-contracts -p pm-client -p pm-platform --fail-under-lines 65
PM_RUST_COVERAGE_LCOV=rust-lcov.info npm run validate -- rust
```

After changing CLI commands or flags, regenerate and verify the browser command
reference with:

```bash
cargo run -- generate-command-reference
cargo run -- generate-command-reference --check
```

The suite covers the private local endpoint (peer checks, permissions, framing),
native-message validation,
encrypted backup recovery and tamper detection, hostile encryption parameters,
secret redaction, vault recovery state, TOTP vectors, URL matching, and
plaintext import/export compatibility. GitHub Actions runs the full test and
strict-lint suite on Linux, macOS, and Windows for pushes to `main` and pull
requests. Browser end-to-end tests run separately on Linux; Rust coverage is
measured by the Linux test job.
Rust build caches are saved on `main` and restored by pull requests, reducing
duplicate cache storage without skipping checks. Default-feature builds remain
covered by the browser integration and release jobs.

Protocol tests check explicit operation tags, named fields, version rejection,
request correlation, and exact secret payloads. The native host receives typed
records, OTP codes, counters, and lifetimes independently of CLI wording. Remote
`--json` results expose records in `data`; config, vault listings and TOTP watch
also expose structured data.

Dependency changes are scanned against the RustSec advisory database and
reviewed on pull requests. Dependabot checks Rust crates and GitHub Actions
weekly, including npm browser-test dependencies and the fuzz harness. Scheduled
security checks audit the Rust and npm lockfiles, including the fuzz lockfile.
Rust dependency audits deny warnings as well as vulnerabilities, including
unmaintained and yanked packages.
Repository secret-scanning and push-protection settings are managed separately
from the checked-in workflows.

Coverage-guided fuzz targets and scheduled CI sessions exercise encrypted headers,
native messages, import parsers, and attachment blobs with the storage records
that reference them. See [fuzz/README.md](../fuzz/README.md) for local
setup, synthetic seeds, and reproducing findings. The CLI and fuzzers share the
production implementation through `pm-service` (re-exported by `src/lib.rs`).

Vault persistence tests distinguish failures before atomic replacement from
failures afterward. The latter retain committed memory and keys and report
uncertain durability, so callers should inspect state before retrying a mutation.

## Android development

Gradle's task-output cache is enabled, and CI runs app assembly, unit tests, lint,
and instrumentation APK assembly in one invocation (`--instrumentation`). The
revocation-policy generator caches only its declared companion AAR input and
resource output; the policy content is unchanged. The configuration cache stays
off because release configuration would store signing passwords in it. PR build
caches stay isolated by GitHub's merge ref, and main warms shared outputs.

Use [the Android build guide](../android/README.md#build) for JDK/Gradle/SDK/NDK
versions, build commands and signing setup. Build JNI libraries and the APK
together; Gradle alone only packages existing `jniLibs` and does not rebuild Rust.

Release APKs are shrunk by R8 with resource shrinking (`isMinifyEnabled` and
`isShrinkResources`); debug APKs are not. Native code finds the JNI bridge and
the rustls-platform-verifier companion classes by name, so
`android/app/proguard-rules.pro` keeps them. Keep any class that Rust looks up
over JNI there too, and check a release APK after changing that bridge: R8
removes anything not kept, and a missing class only fails when Rust looks it up
at run time. R8 mostly shrinks `classes.dex`, which makes up most of an
unshrunk APK's Java side. R8 also renames app classes, so keep
`android/app/build/outputs/mapping/release/mapping.txt` from each release
build: `retrace` needs it to read that build's stack traces and log messages
that name exception classes. CI builds only debug APKs, so build and smoke-test
a release APK whenever the keep rules or JNI bridge change.

The complete Rustls Android AAR is resolved at the companion version in
`Cargo.lock`, including its narrowly scoped HTTP permissions for CA-signed
certificate revocation lists. Vault sync itself still requires HTTPS. Stripping
the AAR to a JAR loses that policy and can produce misleading `Revoked` errors
for valid Let's Encrypt certificates; see
[upstream issue 221](https://github.com/rustls/rustls-platform-verifier/issues/221).

The helper runs Android JVM tests and lint. Shared Rust changes still need the
normal root validation and `pm-mobile` checks; Kotlin/resource changes need the
Android build and the relevant isolated instrumentation tests. A host build of
`pm-mobile` does not compile its Android-only JNI module, so the helper also runs
Clippy on it for the first Android target (`--lint-abi` lints further targets
without building them). Release builds are arm64-v8a only; x86_64 is for
emulators and debug builds. The Android CI workflow builds the x86_64 library the
emulator needs, type-checks and lints arm64-v8a with Clippy, runs JVM
tests/lint, and uploads an x86_64 debug APK. A second
job installs the app and test APKs on an API 34 emulator and runs
`scripts/android_instrumentation.sh`: every unattended instrumentation class in
its own process (`StorageIsolationTest` first, proving no class can reach the
real vault directory), including the emulator-only `MobileIntegrationTest`,
`SyncCredentialKeyTest` (sets and clears a test screen-lock PIN) and
`CredentialEntryTest`, plus
`MobileRedesignTest` in light and dark with screenshots. The screenshots and
per-class logs are uploaded as the `android-instrumentation` artifact. The
script keeps the emulator awake and unlocked, and runs a failed class once more
in a fresh process. A class that passes only on that retry is reported as flaky
in a job warning, with its first log kept as `NAME.attempt1.txt`; a class that
fails twice fails the job. The
script refuses to run on anything but an emulator; locally, start one and run
`ANDROID_SERIAL=emulator-5554 scripts/android_instrumentation.sh DIR`, where DIR
holds both APKs from the same build.

`AutofillFieldCorpusTest` (JVM) lists real-world field descriptions from apps
and Chrome pages with the sign-in role each should get. Add a row whenever
autofill misreads a field. Login/OTP hints and their priority come from
`crates/pm-contracts/src/autofill.rs`, consumed through generated
`extension/shared_rules.js` and Android's cached `autofill_rules` request.
Rust tests require `android/app/src/test/resources/login_field_rules.json` to
match the live tables for JVM tests without JNI; update the fixture when changing
the policy. Card-code exclusions run before OTP hints on both
surfaces; bare "security code" means OTP unless explicitly identified as a card
code. New/confirm passwords are separate from current-password fill targets.
The same confirmation hints select the primary new password for browser saves;
masked card and verification codes are excluded from login capture.

Management widgets live in `MobileUi.kt` and `MobileScaffold.kt`, workflows in
`ManagementActivity.kt` and its screen controllers (`DuoScreens.kt`,
`PreferenceScreens.kt`, `FileScreens.kt`, `CredentialScreens.kt`), and
vault/home/settings screens in `MainActivity.kt`.
`FillActivity.kt` retains the separate compact secure autofill sheet. The root
Rust library owns encryption, validation, persistence, history, import/backup,
OTP/Duo, sync and passkey rules. Mobile preference defaults/ranges live in
`crates/pm-core/src/vault/mobile_tools.rs`; keep `MobilePreferences.kt` explanations consistent.

`SecureActivity` invalidates results on background/lock and captures a screen
revision so late callbacks cannot replace a newer page. Native cancellation
bypasses the vault mutex, interrupts network waits, and returns the owner to locked
state at a safe boundary; only a queued follow-up sync may finish uploading its
already-encrypted snapshot, and its apply step still needs the original session.
Do not weaken these checks to make a UI test pass.

See [Android verification](../android/README.md#verification) for each test's
scope and opt-in interactive biometric behavior. `MobileRedesignTest` can select
light/dark and a fixture-only font scale. Its optional screenshot capture clears
protection only on the isolated emulator with synthetic records; physical-phone
test windows keep `FLAG_SECURE`. Never capture a personal vault for UI review.
Debug fixture activities/document providers are absent from the release manifest.

After phone tests, remove only `dev.nelszack.passwordmanager.test`, force-stop the
main app, restore any temporary device settings, and reopen MainActivity so JNI
uses normal private storage. Never clear or uninstall the main app to update it.
Keep device acceptance separate from synthetic test success in the
[mobile checklist](mobile-implementation.md). Desktop/CLI versioning follows the
workspace; the APK's `versionName`/`versionCode` are maintained independently in
`android/app/build.gradle.kts`. Desktop release archives do not contain an APK.

## Releases

Releases are never published automatically. First push a semantic-version tag
matching the version in `Cargo.toml`, for example:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The `[workspace.package]` version in `Cargo.toml` is the release version and must match
the browser manifest's `version_name` for release packaging. Runtime compatibility
uses the protocol version. The manifest's numeric `version` remains an independent extension-package
revision because browser stores require monotonically increasing revisions.

Then open the **Release** workflow in GitHub Actions, choose **Run workflow**,
and enter that existing tag. The pipeline runs the shared validation command,
including extension version synchronization and coverage, then
creates a **draft** release with archives for Linux x86-64, Windows x86-64,
macOS Apple Silicon, and macOS Intel. Review the draft and publish it manually
from GitHub's Releases page.

Each archive contains `pm`, the browser extension, README, security policy, command
reference, fuzzing guide, shell completions generated by that archive's own
release binary, and the licenses of the fonts `pm` embeds (`assets/LICENSE-*.txt`;
`package_archive.py --require` refuses to write an archive without them). Release binaries keep integer overflow checks and are stripped
of symbols, and build-machine paths are remapped out of them. Archives are
written by `scripts/ci/package_archive.py` with sorted entries, fixed owners and
permissions, and timestamps from the tagged commit, so they do not depend on the
build time. Tags created before the toolchain pin and packaging helper existed
cannot be packaged by the current workflow. Draft releases include generated notes, SHA-256 checksums, and
GitHub build-provenance attestations. Prerelease tags such as
`v0.2.0-beta.1` are marked as prereleases, but still remain drafts until you
publish them.

### Release builds

Shipped desktop archives (the release workflow) use the `dist` profile in
`Cargo.toml`: the release profile with whole-program (fat) LTO. The release
profile itself, used by everyday `cargo build --release`, `npm run bench` and
fuzzing, keeps thin LTO so those builds stay fast. Both use one codegen unit,
keep integer overflow checks, strip symbols, and set `panic = "abort"`, which
drops about 2.5 MB of unwind tables from `pm`. Test harnesses unwind
regardless. To build the same binary locally that a release ships, use
`cargo build --profile dist --locked`; the output is in `target/dist/` (or
`target/<triple>/dist/` with `--target`).

Aborting is safe for secrets because `pm` hardens itself before anything else
(`crates/pm-platform/src/process.rs`): on Linux it is non-dumpable (no core
dump, and same-user processes cannot `ptrace` it or read `/proc/<pid>/mem`) with
a zero core-size limit; on macOS the core limit is zero and release builds deny
debugger attachment; on Windows, the executable is excluded from Windows Error
Reporting for the current user (`WerAddExcludedApplication`, which also covers
fail-fast crashes that skip exception filters), any report still made collects
no heap and shows no dialog, and a panic or unhandled exception terminates the
process directly. The exclusion fails closed: if it cannot be registered and no
existing HKCU or HKLM `ExcludedApplications` value covers the executable name,
`pm` refuses to start (see [SECURITY.md](../SECURITY.md#limits)). `LocalDumps`
under `Windows Error Reporting` (HKLM or HKCU) is administrator policy that `pm`
leaves alone: keep it unset for `pm.exe` where a vault is used. The OS clears an ended process's memory, so nothing remains for
unwinding to wipe. Set `PM_DEV_ALLOW_DEBUGGING=1` to skip hardening in a debug
build (for a debugger, `strace` or a core dump); release builds ignore it.

A panic in the daemon therefore ends it, where unwinding used to lock only the
session. Clients treat that exactly like `pm stop`: the desktop app's status
subscription ends and it returns to the start and unlock screen, the extension
shows the "server not running" badge and fails pending requests, and the CLI
reports that the server is not running. Vault files are replaced atomically, so
the vault on disk is the last committed state. Start the server and unlock again.

Android libraries (`scripts/build_android.py --release`) use the `android`
profile: `dist` with `panic = "unwind"`, because `MobileVault::request` catches
a panic before it would cross JNI and locks the vault instead of killing the
app. `pm-mobile` refuses to compile for Android under `panic = "abort"`, and
debug Android builds use the unwinding dev profile.

Dependencies whose code runs once per window, command, connection or file are
built with `opt-level = "s"`: the D-Bus/AT-SPI accessibility stack, windowing,
clipboard and file dialogs, Clap, HTTP/TLS framing (bulk encryption stays in
aws-lc at the default level), configuration parsing, and the SSH-key, TOTP and
SHA-1 crates. Those last three run once per key load, one-time code or password
revision (audit verifiers are cached per revision), not per byte of vault data.
The workspace crates, vault encryption, key derivation,
serialization, search, strength scoring, Tokio, text shaping and rasterization
keep opt-level 3. Add a crate to the
`opt-level = "s"` list only when it is not on a measured hot path; `npm run
bench -- --suite core` and `--suite desktop` show whether a change slows
anything down. The `dist` profile inherits these per-package settings.

The Linux release job also links with `-z pack-relative-relocs` (DT_RELR). That
needs glibc 2.36, which is older than the glibc the binary already requires when
built on the runner (aws-lc references `__isoc23_strtol`, from glibc 2.38). The
job checks the binary's required glibc version and fails if packed relocations
ever raise it. Local builds leave the flag out, so a binary built on an older
distribution still runs there. Android libraries use the equivalent packed
relocations (`scripts/build_android.py`), which the loader reads from API 28,
the app's `minSdk`.

What each setting buys, as measured when they were introduced (sizes are
approximate and shift with dependencies and the toolchain):

| Setting | Effect |
|---|---|
| Fat LTO (`dist`) | `pm` about 8% smaller than thin LTO; a clean build takes about 20–50% longer |
| `opt-level = "s"` for the crates above | `pm` about 4% smaller with either LTO mode; no measurable slowdown in the core, desktop or IPC benchmarks |
| Both together | `pm` about 12% smaller with default features, 8% without |
| DT_RELR (Linux release job) | about another 1 MB off `pm` |
| R8 for release APKs | the APK about 35–40% smaller |
| Packed relocations for `libpm_mobile.so` | about 650 KB smaller per ABI |

Building every crate at `opt-level = "z"` would shrink `pm` by about a third,
but it slows key derivation, serialization and rendering, so no profile does
that.

## Development

Vault logic lives in `crates/pm-core/src/vault/`, grouped by entries, queries, recovery, OTP, Duo,
imports, exports, backups, and persistence. Each complete item owns its metadata,
secret history, authenticators, Duo enrollment, revision, and active/trash state.
The encrypted `VaultDocument` has its own schema version and vault identity;
paths, keys and runtime review tokens are excluded from it.

Mutations stage affected complete items and serialize a combined document view.
Live state changes only when the atomic manifest replacement commits. A failure before
replacement discards the staged data; a directory-sync failure afterward adopts
committed state and keys and reports uncertain durability. Imports stage a bulk
change. Secret fields wipe on drop, including validation and early-return paths.
Memory-only mutation tests use an explicit memory store; missing credentials
cannot silently turn a persistent write into a memory-only success.

Every saved vault is transaction storage (`VaultStore::Log`): each
transaction is one authenticated, chained log frame and an atomic manifest
replacement, compacting into a fresh checkpoint every 1024 frames, on data-key
rotation, or on full replacement. New, restored and imported vaults are created
as layouts (`Vault::install_new`); a portable snapshot found at a vault name (a
download or recovery copy) converts on its first unlock. Every object is
encrypted under subkeys of a random data key that the password or key file only
wraps, password KDFs come from a profile allowlist and run through the
process-wide budget in `crates/pm-core/src/kdf.rs`. See
[storage-log.md](storage-log.md) for the key layout, format, crash/commit rules
and threat model. Cloud sync sees a materialized portable snapshot
(`sync_path`), so the engine and wire format are unchanged.

The daemon's bounded worker owns `VaultSession::Locked` or a complete unlocked
vault with cached encryption material. Wire `PasswordType` carries only a password
or key path; local `VaultCredentials` explicitly represents locked, supplied, or
session state (the data key and its key block, never the password) and wipes
its material on drop. It prioritizes lock/shutdown control work,
uses one inactivity deadline, and publishes nonsecret status independently of
long operations. A filesystem commit already in progress must finish at its safe
boundary before locking. Duo and breach network waits run outside the owner;
Duo finalization rechecks the unlock session and item revision.

#### Local endpoint

The service listens on a private OS-local endpoint, never on a network port
(`crates/pm-platform/src/endpoint.rs`, `crates/pm-service/src/server/listener.rs`):

- **Unix:** a socket `<tag>.sock` in `$XDG_RUNTIME_DIR/pm/`, or, without a
  runtime directory, in `<temp>/pm-<uid>/`. The directory is created `0700`; an
  existing one must be a real directory (not a symlink) owned by this user, and
  is tightened to `0700` by the server. The socket itself is `0600`. The server
  checks every accepted connection's peer UID (`SO_PEERCRED`, `getpeereid` on
  macOS/BSD) and closes a connection from anyone else before reading a byte or
  spending a connection slot on it. The client refuses an endpoint whose
  directory is not private to it, or whose peer is another user, before it
  sends anything.
- **Windows:** a named pipe `\\.\pipe\password-manager-<tag>`, created with an
  owner-only DACL, `PIPE_REJECT_REMOTE_CLIENTS` and `FILE_FLAG_FIRST_PIPE_INSTANCE`
  for its first instance (so the service never shares a name another process
  created first). The server compares each client process's user SID with its
  own; the client opens the pipe at identification impersonation level and
  checks the server process's SID the same way.
  A pipe name stays taken while any end of any instance is open, so clients
  close a channel's handles as soon as it ends, and a starting service waits
  up to 3 seconds for the name of the one it replaces.
- **One endpoint per data directory.** `<tag>` is the first 16 hex digits of
  BLAKE3 over the data-directory path, so test and portable profiles (different
  `PM_DATA_DIR`) never meet and there is no port to configure or collide on.
  The server binds only after taking the data directory's lock; a stale socket
  left by a crash is replaced, and a server removes the socket on exit only if
  it is still the one it created.
- **Stopping closes the endpoint first.** The stop request itself removes
  the socket file on Unix (only if it is still the one this server created),
  so new clients find no server even if the accept loop is held up. The accept
  loop then stops listening and answers the connections that had already
  arrived as a stopping server. The stop request reports success only once
  the endpoint is closed; if that takes more than 2 seconds, it reports that
  the server is still stopping (an error, exit code 1), and the server
  stops anyway. The shutdown work (cancelling cloud sync, locking the vault
  and clearing the clipboard) follows while the server still holds the data
  directory's lock, and the server exits only after the stop reply is written.
  A command right after `pm kill` therefore finds no server, never one that
  has stopped accepting. A server starting meanwhile waits up to 10 seconds
  for that lock while its owner no longer answers. Server diagnostics go to
  stderr through one thread and are dropped when stderr is a pipe nobody
  reads, so logging never blocks the accept loop.

The wire protocol (`PROTOCOL_VERSION` 12) is plain framing: the client opens
with the 4-byte preface `PMS3`, the server answers `PMS3` plus its protocol
version (big-endian `u16`) and nothing else, and then each request and reply is
a 4-byte big-endian length followed by a MessagePack body (16 MiB limit,
taken from the shared request memory budget before the body is read). A client
of another protocol version stops at the greeting with an error naming both
versions; an older client's preface (`PMS2`) is closed without an answer.

Protocol 11 used loopback TCP with a token file and per-record
XChaCha20-Poly1305. That layer is gone: the token was readable by every process
of the same user, which is exactly the set of principals the OS now admits, and
nothing else can reach a socket in a private directory or an owner-only pipe.
With no network path, the AEAD only protected against attackers who could
already read the token, and kernel stream ordering makes per-record sequencing
pointless. Removing it removes the token lifecycle, the pre-authentication
handshake slots and a copy of every message. Same-user processes are not
separated from the vault service, as before.

The accept loop never waits: it refuses connections beyond the
connection limit, and a request then takes a permit from its class
(ordinary requests; lock/stop/operation-status control; person or network waits
such as passkey confirmation, Duo, cloud sync and audits) or gets an immediate
busy reply. Status subscriptions have their own limit.

#### Request admission

Memory is admitted per request and held for the request's whole life
(`crates/pm-service/src/server/admission.rs`), not just while its frame is
decoded:

- **Requests.** Before a request body is read, the server admits twice the
  frame's announced length (the frame and its decoded form) from a 64 MiB
  request budget. The admission travels with the request through the class
  permit, the vault worker's queue and execution, and is returned only after
  the reply has been written (on a channel, the reply carries it back to the
  writer). A frame that cannot be admitted waits up to 10 seconds for running
  work to return memory; the socket's buffers hold the unread body meanwhile.
- **Replies.** A reply's encoded size is measured without allocating it, then
  admitted from a separate 64 MiB reply budget before it is encoded, and
  written in 256 KiB pieces, each of which must make progress within two
  seconds (a large reply to a slow reader is not cut off by a deadline sized
  for a small one). A reply that cannot be admitted in time is not written: the
  client sees a lost reply, which for a mutation is uncertain and reviewable,
  exactly as for a failed write.
- **Reserved capacity.** 2 MiB of each budget is held back. Only a frame of at
  most 64 KiB may take from the reserve, and once decoded only control work
  (`Lock`, `Kill`, `Status`, `OperationStatus`) keeps it; anything else must
  trade it for general memory or get a busy reply naming its request ID (it
  never ran, so it may be sent again). A reply knows its request, so only a
  control request's reply (and a channel's `opened` and `closed` records) may
  take reply reserve: stalled bulk replies, however small, cannot use it up.
  The request reserve has no per-connection share: requests are admitted
  before their command is known, so many connections announcing small frames
  can hold it while general memory is full. Only processes of the same user
  can connect, and they can already stop the service, so this is accepted. Eight connection slots beyond the 128
  ordinary ones likewise accept only control requests. Lock, stop and status
  therefore stay admissible however much bulk work is queued.

#### Native bridge

Browsers start the native-messaging host named in the manifest that
`pm native-host install` writes: `pm-bridge`, a separate executable installed
beside `pm` (linked from the data directory on Unix; copied there on Windows,
with `desktop-executable.json` naming the `pm` it opens for `openDesktop`, so
updating `pm` never fights a running bridge). It is built from
`crates/pm-bridge`, which depends only on `pm-contracts`, `pm-client` and
`pm-platform` (`scripts/check_dependency_boundaries.py`), so it carries no
vault, service, async runtime or renderer.

The extension keeps one port, so each extension instance runs one bridge
process. On that port:

```text
 extension                 pm-bridge (one process per extension)            pm run
 one native port      ┌─────────────────────────────────────────┐
 requests by ID  ───▶ │ reader ─┬▶ control lane  2 workers ─┐  │
                      │         ├▶ long lane     2 workers ─┼──┼─▶ persistent channel
                      │         └▶ bulk lane     4 workers ─┘  │   (8 in flight)
 replies by ID   ◀─── │ status thread (≤ 2) ───────────────────┼─▶ status connection
 status records       │ watchdog: answers each request by its  │
                      │ deadline; cancel handled by the reader │
                      │ writer thread: queued answers, control │
                      │ ones first; nothing else blocks on it  │
                      └─────────────────────────────────────────┘
```

- **IDs.** Requests carry IDs (positive, at most 2^53 - 1); the bridge answers
  each exactly once, in any order. An ID already pending, or a frame that is
  not a valid request, is answered with ID 0 and never runs.
- **Lanes.** Each action's contract `lane` picks a lane with its own workers
  and bounded queue: control (status, lock, operation status, open desktop:
  2 workers, 16 waiting), long (Duo and passkey user verification: 2/8) and
  bulk (everything else: 4/32). The eight workers equal the persistent
  channel's in-flight limit. Lock and status therefore never wait behind bulk
  reads or a Duo wait, and a full lane answers "busy" at once without sending.
- **Deadlines.** Each request is answered by its policy `timeoutMs`, counted
  from when the bridge reads it. A request still queued then was never sent
  (a worker checks the deadline as it takes the request, under the same lock);
  one already running is answered as timed out (uncertain, with its operation
  ID, when it mutates) and its late reply is discarded. The extension expects
  every answer by the deadline plus five seconds; only a port silent past that
  is closed, settling everything sent on it.
- **Cancel.** `cancel` with a `target` ID withdraws a queued request (answered
  as cancelled before it was sent) or ends a status subscription. A running
  request completes and is answered.
- **Status.** `statusEvents` streams the server's pushed records under its
  request ID from a thread of its own (at most two per port), on its own
  service connection; the server's limit refusal ends it with an error under
  that ID, and the extension falls back to polling.
- **Output.** Answers are encoded where they are produced and queued for one
  writer thread, which writes control answers (and status records) ahead of
  bulk ones, but at most eight in a row while a bulk answer waits, so a stream
  of status records cannot hold one back; nothing writes to the browser under
  a lock. A browser that stops
  reading therefore blocks only that thread: requests are still read, run,
  cancelled and expired. If one write stays blocked for 30 seconds, or more
  than 16 MiB of answers wait, the bridge drops every request and exits, and
  the browser sees the port close and reconnects.
- **Receipts.** Mutation receipts, durability uncertainty and the 1 MiB reply
  fallback are unchanged (`request.rs`, `frame.rs`). The extension still runs
  mutations other than lock one at a time and persists their identities first.

A browser registered before the bridge still starts `pm` as `pm-native-host`;
`pm` then answers its first request with an error asking for
`pm native-host install` and exits.

#### Browser listings

`getLoginItems` (a site's logins) and `getAutofillItems` (payment cards or
identities, by `kind`) both become `ServerCommand::BrowserItems` and answer an
`ItemPage` (`Vault::browser_items` in `crates/pm-core/src/vault/browser.rs`):

- **Filters.** `query` searches names, usernames and addresses (case ignored,
  at most 256 bytes) over every match, not a loaded page; `authenticator`
  keeps logins with a one-time code; `fields` (`username`, `urls`, `tags`)
  keeps only those optional summary fields.
- **Pages.** A page holds at most 500 summaries and 256 KiB of them, and always
  at least one; `total` counts every match and `cursor` names the next page
  (absent on the last). A summary shows at most 256 characters of each name,
  username, address and tag (then "…"), and at most 16 addresses and tags, so
  one item never outgrows a page whatever was imported; IDs and revisions are
  exact, and searches still read the whole values. A page with such a preview
  says `truncated`: a search over its summaries can miss, so clients search on
  the server even when they hold the whole listing.
- **Cursors.** A cursor is the next offset with a keyed BLAKE3 tag over the vault
  ID, revision, offset and query. Its key is random per unlocked vault, so a
  cursor from another unlock session, another query, or before any vault
  change is refused as a conflict ("The vault changed since this list was
  loaded"), never misread as a page of a different listing.

The popup and Duo follow cursors to the end (`vault_items.listAll`), starting
again when the vault changes in between. The picker loads one page, shows
"Showing N of M" with **Load more**, and filters locally only while it holds
the whole listing and none of it is truncated; otherwise each search goes to
the server (`searchSecurePicker`), and only the latest answer applies. The
popup's site search likewise asks the worker (`popupSiteSearch`) for a
truncated listing, runs again whenever the listing reloads with text still in
the box, and may fill or copy what it found (a login added or changed since
the listing included) at the revision it read, for the same tab, site and
unlock session. A search follows every page of its matches, one bounded page
per request; matches are a single site's logins, so this is not capped.

What the popup may fill or copy is exactly what it shows. It shows up to
three result sets, each held by the worker per popup document: the site
listing, the site search's results and the vault-wide search's results
(`popupSearch`). Each popup document sends a random instance ID with its popup
actions and numbers every listing load, search and reset from one counter
that only grows. For each kind the worker keeps the latest number it has heard
and the set shown for it: a newer number empties the set (a listing stays
usable until the next one is recorded), an older one is refused, and an
answer is recorded only while its number is still the latest, so a superseded
search, or one sent against a listing since replaced, records nothing. A new
listing drops the site search's results. Whenever the popup stops showing a
set (the search text is edited or cleared, a search or listing fails) it sends
`popupReset` for that kind, and the worker drops the set. The popup also
reports which site rows it renders (`popupView`), as a numbered view of the
listing or the site search's results. The view covers the rows left after its
own filtering, the worker's search and its 50-row limit, and the popup reports
it again whenever those rows change. A login is filled or copied only through
the latest view that holds it. A listing row hidden by a search, or one past
the row limit, is not usable until it is shown. "Show more" adds 50 rows at a
time, up to `SITE_ROWS` (10,000, in `popup_state.js`). That is also the most a
view may name, so every rendered row is usable; past it, the popup asks for a
narrower search. Copy item names the vault
set's number, and Save names the listing's (`listing`).

When the worker does not hold that set (it forgot the popup: at most eight
popups are kept, the least recently used going first, and a lock forgets them
all; or the number does not match; or the listed page changed), it answers
`{ success: false, stale: true }`. The popup then clears its rows, lists the
site again and reruns its vault search. It does not repeat the action: the
user clicks again. When the vault locks, the popup also cancels searches still
waiting for their typing delay. `ui_runtime.test.js` drives two real popup
pages against the real popup service over a vault whose answers are held or
fail as a script says, both through the reviewed interleavings and through
seeded random ones (`PM_INTERLEAVING_SEEDS` runs more). After every step it
checks that each row shown fills and copies its own item: the fake page claims
every fill token, and the fake vault refuses another revision or unlock
session. It also checks that no item left unshown (the listing's, either site
set's, the vault search's) can be filled or copied with any number the popup
sent, or none. Runs alternate between a truncated listing, which the worker
searches, and a complete one, which the popup filters itself.

Popup actions (`popup*`) accept only the action popup itself: a sender from
this extension whose URL is exactly `popup.html`, with no `sender.tab`. Chromium
gives the action popup exactly that. A `popup.html` opened in a tab, or with a
query or fragment, is refused, and its popup actions answer "Invalid popup
request". Such a page still gets status, Lock and Open desktop app through the
router's page role, which is how the Playwright suites use it: Playwright
cannot reach an action popup's page. `extended_flows.spec.cjs` opens the real
action popup with `chrome.action.openPopup()` and sees its opening listing
request accepted, then sees `popup.html` in a tab refused. Firefox documents
the same `MessageSender` fields (`url` is the sending page, and `tab` is
present only for senders in a tab), but the generated Firefox build is not
covered by browser tests.

#### Persistent channels

The desktop app and the browser bridge keep one connection open and send many
requests over it (`ServerCommand::OpenChannel`); one-shot CLI commands still
use a connection per request. A channel is an ordinary connection whose first
request is `OpenChannel`. The server answers with an `opened` frame and from
then on:

- **Frames.** Requests keep the 16 MiB size limit and the shared request
  memory budget (each request's admission is held until its reply is written),
  and a started frame must arrive completely within 10 seconds.
  The first frame that is not a valid request closes the channel. Replies carry
  their request ID; the client delivers each only to the request waiting for
  that ID and drops any other.
- **Session binding.** The channel is bound to the unlock session current when
  it opened (or to the locked state). A lock, inactivity or OS lock, another
  unlock, a vault switch, or a server stop closes every channel bound to the
  old state. No reply is written once the published session differs from the
  binding (checked before each write), so no reply outlives a lock. Requests
  still running are not cancelled (their own session checks and receipts stay
  authoritative), but their replies are dropped. Commands that start, end, or
  replace the session (`Unlock`, `New`, `CreateAndOpen`, `Lock`, `Kill`,
  vault deletion, new-vault import) and `StatusEvents` are refused on a channel;
  clients send them on their own connection. A server restart ends the
  connection, and the client reconnects to the new server.
- **Closing.** The server's last record is `closed`, naming how many request
  records it accepted. Later records were never executed, so the client sends
  them again on a new connection, exactly as if the connection had failed
  before sending. A request that was accepted but got no reply is uncertain,
  like a lost one-shot reply: a mutation is never resent and stays reviewable
  through its operation ID. A connection that ends without a `closed` record
  makes every request in flight uncertain. A request whose write fails is
  sent again only when the write provably never started: no byte of it was
  written and the OS refused the write before accepting it (a failed Unix
  socket write moves nothing; on Windows, `WriteFile` failed at once). A
  Windows pipe write the OS accepted and that then failed or was cancelled
  is possibly delivered whatever byte count it reports (a cancelled write can
  report none after the reader took a prefix), so that request is uncertain
  too (`pm_platform::endpoint::possibly_delivered`).
- **Limits.** At most 16 channels per server (more are refused; the client then
  uses one-shot connections for 30 seconds), 8 requests in flight per channel
  (more get a busy reply; the client never sends them), and a 60-second idle
  timeout with nothing in flight. Every request still takes a permit from its
  class budget, shared with one-shot requests. Status subscriptions remain separate
  connections with their own limit; a channel carries no pushed status.
- **Refusal.** A server that refuses `OpenChannel` closes the connection
  before `opened`, so the client sends that request one-shot.

CLI commands send their request directly instead of probing status first. A
failed connection (nothing sent) is reported as a stopped server; `pm new` and
`pm unlock` then start the server and send the same request once more. Requests
that may have reached the server are never resent. `pm new` uses
`CreateAndOpen`, which installs the key derived for creation as the unlock
session; its `CreatedVault` reply distinguishes "created and opened" from
"created but could not be opened", and the CLI never creates again after the
latter. `pm start` takes the directory lock to prove no server is running
(no loopback probes), then reads one JSON readiness record from the child's
inherited stdout pipe, written after the authenticated listener is bound; the
child then points stdout at the null device. The record is unauthenticated, so
`start` confirms it with one authenticated status request. Ordinary CLI
commands use a single-threaded Tokio runtime; only `pm run` uses worker threads.

The protocol uses versioned envelopes, explicit operation tags and named fields.
Domain reads return records; `crates/pm-client/src/client/presentation.rs` formats human output,
and the bridge only adapts browser framing and validated operations. CLI
output settings are explicit values in the executable; reusable clients return
results instead of terminating the process.

Mutation IDs deduplicate requests within a running daemon, with up to 256 retained
results and a 64 KiB limit on each cached result. Large reads/reports retain only
a receipt. Expected item revisions reject stale edits. Receipts distinguish
pending, committed, failed, unknown, and committed-but-durability-uncertain states.
Locking discards cached secret responses while retaining nonsecret receipts.
Receipts are not durable across daemon restarts or unlimited retention. An unknown
outcome requires state inspection and explicit acknowledgement in the desktop client or extension popup;
a pending operation cannot be acknowledged. Neither reconnect nor acknowledgement
replays an uncertain write. Remote Duo effects can remain uncertain even when the
local vault is healthy.

The extension keeps dependency-injected background services for native requests,
status, navigation context, pickers, prompts and message routing. Only trusted
extension decisions authorize saves and selected-secret release. Nonsecret
username navigation context and unresolved operation IDs/actions use session
storage; secret decision windows are invalidated on worker restart. The worker
never asks for status on its own: starting it touches only storage (it expires
pending-username records a stopped worker left behind) and there is no alarm.
Status is checked when an extension view opens (popup, picker, prompts), which
subscribes to pushed status until ten seconds after the last view closes (with
two-second polling if the subscription is refused), and when a page flow needs
it (passkeys, Duo, saves). While nothing follows it, the badge keeps the last
known state in grey. The native port closes when idle and reconnects after a
bounded silent-port deadline.

Each extension rule has one home. `background_windows.js` registers every
extension page with its command-contract sender role (the router enforces the
contract's `allowedSenders`, and the build bundles each registered page) and
each decision window's size. `decision_page.js` gives the picker, save, Duo and
passkey windows their token, request/error style, status follow-up and "Open
desktop app" button. `vault_items.js` maps item summaries and runs vault search;
`credential_fields.js` asks the contract which credential field is too long;
`operation_outcome.js` reads operation receipt states for the worker and pages;
`site_names.js` names sites and normalizes the "Never for this site" list.

Every extension script is a CommonJS module with explicit `require`s; nothing
depends on load order or shared globals. The content script, service worker
(`background.js`), and each page (`popup.js`, `picker.js`, and the three
prompts) are entry points. The only classic scripts are `webauthn_page.js` and
`webauthn_bridge.js`, which run in the page's own world. A per-document/root
controller captures credentials from supported nested open shadow roots and
cleans up its observers and listeners. Closed shadow roots are not supported.
After editing frontend modules, regenerate the checked-in bundles:

```bash
npm run build:extension
```

The dependency-free build writes one `*_runtime.js` per entry point
(`content_runtime.js`, `background_runtime.js`, `popup_runtime.js`, …), which the
manifest and pages load; Firefox's event page loads the same worker bundle.
Unit tests run the authored modules (`loadModule` in `extension/test_harness.cjs`);
unit tests, browser tests and shared validation check that the bundles are current.
Browser operation policies, runtime validators and TypeScript declarations come
from `crates/pm-contracts/src/protocol/native_contract.rs` and its template. The
same command writes `extension/shared_rules.js`, the generator policy and
autofill field rules that content scripts and the popup use, kept separate
so pages do not load the whole contract. Regenerate them with:

```bash
cargo run -- generate-command-contract
cargo run -- generate-command-contract --check
```

See [Testing](#testing) for prerequisites and CI checks.

## Simplified boundaries

The desktop is the full vault editor; the browser extension handles site-scoped
selection, autofill, credential-save decisions, signup generation, Duo prompts,
status, locking, and operation review. The full browser manager and its native
editing API are removed. Popup acknowledgement requires a server review reporting
an unknown operation plus explicit inspection; it never replays the original write. Recovery identities for
retired editor operations remain reviewable after an extension upgrade.

CLI `list` and `search` and desktop search translate into one `List(SearchFilter)`
RPC. The current local protocol version is **12** (12 replaced loopback TCP,
its token and channel encryption with private local IPC, and the storage
migration commands with data-key rotation), defined by
`crates/pm-contracts/src/protocol.rs`; older contracts are rejected. Stop the
daemon with the previous build before replacing it, then register the bridge again (`pm native-host install`),
reload the extension, and start the new daemon. An older daemon cannot accept a
current-protocol stop command. Local protocol versions, encrypted document schema,
cloud HTTP API, and Android APK versions are independent.

Session lifecycle commands run before unlocked dispatch. Other commands borrow a
complete vault and its cached credentials through `with_unlocked`; ordinary errors
retain the same session epoch, while a panic leaves the session locked (in a debug
build or on Android; release desktop builds abort, see [Release builds](#release-builds)). Desktop
request activity is one `RequestState`; edit/view refreshes share an `ItemIntent`.
The persistence encoder streams ordered item references with the existing schema.

Sync server deployment is an independent administration task. The Rust binary no
longer embeds Go source, installer scripts, SSH state, or remote-update logic.

### Performance boundaries

Desktop status reads cache vault and pending-operation directory listings by path
and directory metadata. Local mutations invalidate the
appropriate cache, explicit vault refresh bypasses it, and a short expiry bounds
staleness on filesystems with coarse directory timestamps. Operation journal writes
still sync the file and parent before sending a mutation.

Vault persistence streams an ordered merge of live and staged item references into
the existing named-field document format. Search lazily caches normalized metadata;
notes and secret custom-field values are excluded from that index. Indexes are wiped
on invalidation or lock and never enter the encrypted document.

The unlocked session keeps runtime-only read indexes beside the items
(`ReadIndexes` in `crates/pm-core/src/vault/query.rs`): name and public-metadata search columns
in blocks of 256 item IDs, a saved-origin index for browser and Android matching
(exact `(scheme, host, port)` keys plus wildcard parents, so a lookup touches
only candidate items and still re-checks each with the ordinary matcher),
whole-vault list orders and facet counts, and audit facts (SHA-1 password
verifiers, duplicate identities, and the last report, which expires at the next
stale-password boundary or when the clock moves backwards). A committed
transaction updates them by changed item ID before adopting the overlay;
`item_mut`, data replacement, and lock drop them all. As a guard against a
future mutation that bypasses those hooks, the indexes reset when the item count
changes, search blocks are rebuilt whenever their ID layout differs from the
item map, and list/audit fast paths fall back to whole-vault scans when an index
names a missing item. Notes and secret custom fields are never indexed.

Search columns lowercase each public value straight into a buffer that is wiped
when it grows or drops (`push_lowercase`, which matches `str::to_lowercase`
exactly, including the context-dependent final sigma). A query that the columns
answer never builds an item's per-field search metadata; it is computed only for
a constraint no column answers (username or URL filters, or a block without a
column yet). List pages are allocated at their known length, and a stale cached
order still drops the partial page, clears the list cache and falls back.
Rarely used item data lives behind a pointer: authenticator and Duo records are
boxed, and the decrypted SSH key cache allocates only once an SSH item's key is
used, so a large vault of ordinary logins stays compact. Audit snapshots share
each item revision's labels (`AuditLabels`) instead of copying them; the last
owner wipes them. Exports stage plaintext in one fixed 64 KiB wiped buffer that
never reallocates.

JSON imports never build a tree of the whole document
(`crates/pm-core/src/vault/import/json.rs`). A first pass checks every budget
without building anything: at most 100,000 items (each counted before it is
read), 32 nesting levels, 16,384 JSON values per item, strings no longer than a
maximum-size attachment in base64, at most 256 root properties, and no
repeated property at any level (an object compares its first 32 names
directly, then keeps only hashes of them). It also collects the root facts
conversion needs wherever they appear (portable format and version, Bitwarden
encryption flags and folders), keeping at most 16 MiB of that metadata. A
second pass reads only the text the first pass accepted, so every value it can
build is within those budgets and it repeats none of the checks. It streams the
items one at a time and converts each before reading the next: portable items
decode straight into their typed form; a third-party record's text is found by
walking the accepted text's structure (not serde_json's `RawValue`, whose feature
changes how every `Value` reads an object keyed by its marker), then decoded
typed when it is a plain login (the shape most exports use) and otherwise into a
`Value` that is wiped on drop; portable attachments are counted against the per-vault
attachment budget before each is decoded. Tests compare the streamed result
with whole-document conversion of the same records, and check that each
budget accepts an import exactly at its limit and rejects one past it.

The desktop list requests its first page (200 items with the global tag facets)
and shows it at once, then reads the whole list in one background request that
never marks the window busy. That reply replaces the first page only for the same
service endpoint, session and load; any other list reply (refresh, save) ends the
load, and a failed read reports that some items could not be loaded. Searches and
filters apply to the loaded part until the whole list arrives. Paging the rest
through 1000-item cursor pages measured twice as slow as one whole read.

Item rows are built inside `lazy`, keyed on the item/match epochs, the open
item, the selection, the enabled state, sort, page, width, and the visible row
window. Only rows near the scroll offset (plus four rows of overscan) are built;
fixed-height rows and spacers keep the scrollbar and offsets of a full page.
Tab from a row moves focus to the next row of the page, scrolling it into view
first (`move_list_focus`). Rows never contain revealed secrets. A narrow window
showing an item or the editor does not build the list. Lengthening the search
query refines the previous matches instead of rescanning every item. Revealed
secrets and generated values hide at a single deadline wake rather than through
one-second ticks; shown one-time codes keep their per-second countdown.

The content observer keeps a cache of subtree membership across attribute
changes, bounded by retained elements rather than root count so many small shadow
trees do not evict each other. Structural mutations and explicit discovery
invalidate it; cached elements are still checked for newly attached open shadow
roots, and one frame's pending subtrees share a single read phase. Inside a read
phase, each field's labels are looked up once; after a tree's first four fields,
they come from one per-tree index of labels with `for` plus ancestors, filtered
by each label's live `control` (`HTMLInputElement.labels` walks the whole tree
for every field whose cached list a structural change invalidated). Picker controls, the generator and the
extension-page bridge load only when a frame first shows a control or opens a
prompt; credential capture listeners start immediately. Duo detection
(`content_duo.js`) runs only in Duo-hosted documents, in a top-level document
the worker arms for five minutes after a Duo-enrolled login was selected or
submitted in its tab, and in a page the popup's "Check this page for a Duo
request" arms for two minutes. Each later top-level document asks once when it
starts (`duoArmState`: one message, no native request; a prerendered page asks
when it is activated), and the current document asks when the worker notifies
it (`pmDuoArm`, a notice with no data). The worker answers yes only for a
document whose browser-reported origin is the sign-in's (never an opaque one),
with the arming's remaining time. That is used instead of `tabs.onUpdated`, which
fires for every title, favicon and audio change in any tab, and
`webNavigation`, which needs another permission and cannot leave out subframes
when it registers. Armed tabs are kept in `storage.session` (trusted contexts
only), so a worker restarted between the sign-in and the Duo step still arms
the tab. Every change waits for the stored set to be read and is saved with it.
Replaced tabs keep their arming, closed tabs drop it, and the first status that
names another unlock session drops arming recorded in an earlier one. A watching document has its own observer (text, children and the
`class`/`style`/`hidden`/`aria-hidden`/`open` attributes that reveal existing
markup), scans after a 300 ms coalescing delay and asks the worker to check remote requests
every five seconds only while a challenge is shown. Other documents register
one message listener and nothing else; the form-control observer never watches
text.
Controls are positioned only while their field is near the viewport
(IntersectionObserver). After page mutations, a field's site-icon hit test
(`elementsFromPoint`) repeats only when the field moved or resized, an ancestor
changed, or something changed within three levels of it (not past its form);
window resizes and unknown layout changes still repeat it for every field.

Requests and replies are serialized straight into their outgoing frame
(`protocol::framed`), a wiped buffer with the length header reserved in front,
so a message is never copied between encoding and the socket. Replies are read
into one wiped buffer of the announced length, after checking it against the
client's response limit. Tests cover split, oversized and trailing-data frames.

`pm` resolves a few exact argument shapes without building the full Clap command
tree (`crates/pm-service/src/cli/fast.rs`): `status`, `run`, `list`,
`get --id <digits>`, plus `--version`/`-V`. Anything else, including help, other
flags, option terminators and invalid input, goes through the full parser.
Unit tests compare each accepted shape with Clap's result and each rejected one
with Clap's errors, so the fast path cannot change behavior. Shell-completion
setup runs only when the `COMPLETE` variable is set. The browser bridge is its
own executable with no async runtime or command parser.

The desktop draws its interface in the bundled Fira Sans
(`assets/FiraSans-Regular.ttf`, SIL Open Font License) plus the Material Icons
subset, and starts with only those fonts instead of scanning every system font
before the first frame (`crates/pm-desktop/src/gui/fonts.rs`). It does not
follow the system's UI font. A character neither font has (a list row's check
mark or star, emoji, other scripts) loads a system font the first time it is
shaped, through the hook in the vendored `iced_graphics`
(`vendor/patches/iced_graphics/README.md`): on Linux the one font Fontconfig
matches from its own cache, on Windows and macOS a few symbol and emoji fonts,
then every system font once if those lack it. That scan runs synchronously while
the text is shaped, on the UI thread, so on Windows and macOS the first character
outside the candidate fonts (another script, an uncommon symbol in an entry's
name) stalls that frame for as long as the old startup scan took; the UI's own
strings never reach it. Removing the stall needs the platform's own fallback
lookup (DirectWrite font fallback, Core Text cascade lists), as Fontconfig gives
Linux.

The vendored renderer's per-frame changes, and the tests that
keep its pixels identical to upstream, are described in
`vendor/patches/iced_tiny_skia/README.md`.

Inside one synchronous read phase, the content scripts also cache each field's
descriptors, autocomplete tokens and login-role classification, so discovery
classifies every field once. These caches never outlive the phase, so a page
mutation or an autofill write always sees fresh values. A field that already
has its picker control only schedules a reposition when discovery revisits it,
and the mutation's targeted hit-test invalidation still decides whether it is
probed again.

The sync server copies ciphertext through pooled 32 KiB buffers, cleared before
each reuse. Authorization still opens the device's registration file on every
request, so revoking a device takes effect immediately, but reads only one byte
to confirm the file is non-empty.

Android opens the local vault list first and queues the startup sync behind the
first drawn page; a sync that changes the vault revision reloads the list through
its normal selection/cursor validation, while a failed one leaves the local list in
place. The search delay follows recently measured native search time and typing
cadence instead of a fixed 220 ms floor. Autofill chips come from
`login_suggestions`: at most the chip count of public fields (no URL lists or
secrets), the same order as the full `logins`/`hostname_logins`/`otp_logins`
reply, bound to the unlock session the grant was checked in; the secure sheet still
loads and revalidates the full list before filling. The passkey provider verifies
the caller (Digital Asset Links for apps) while the user unlocks, joins that result
before any consent screen, and cancels it with the activity; pre-consent then
validates only the selected credential (`passkey_validate`). Passkey identities are
indexed by RP ID within the unlock session, keyed by vault ID and revision, dropped
before every mutation path that can skip a local revision step (sync applies,
credential changes), and wiped with the session on lock. The JNI text call parses
secret-free hot requests (status, lists, autofill and passkey lookups) directly
into the typed request, falling back to the general wiping parser for anything else
or anything the typed parse refuses, and serializes its reply envelope without an
intermediate JSON tree. Vault commands with no deferred work no longer enter (or
build) the async runtime.

### Performance benchmarks

Run the opt-in suite with `npm run bench`. Rust workloads use optimized release
builds; the first run compiles the CLI library and desktop test harness and can
therefore take several minutes. Chromium must already be installed for Playwright
(the same browser used by the E2E suite). Benchmarks never install dependencies.

```bash
npm run bench -- --quick
npm run bench -- --suite core --sizes 100,1000,10000 --samples 15
npm run bench -- --suite desktop
npm run bench -- --suite browser
npm run bench -- --output test-results/benchmarks/before
# Make a change, then compare matching workload sizes using a fresh directory:
npm run bench -- --output test-results/benchmarks/after --baseline test-results/benchmarks/before/summary.json
```

`--quick` reduces sample counts and sizes; it still uses release builds.
`--profile dev` is useful for checking the harness against existing debug builds,
but those timings cannot be compared to release reports. All normal tests skip
the ignored `performance_benchmarks` functions; timing noise never fails CI.

The workloads cover full snapshot serialization and a one-item overlay, cold and
warm searches, uncached private-note searches, portable JSON import, forced and
cached directory discovery, and real Chromium DOM discovery with attribute-only
and structural changes, including open shadow roots. Rust fixture construction,
source JSON creation, filesystem fixture creation, and warmup are excluded from
timings. Returning/dropping results is included. Cold-search fixture cloning is
excluded; it resets the runtime index rather than evicting CPU or OS caches.
Directory scans use the OS page cache, so they are not cold-disk measurements.
Serialization timing excludes encryption, KDFs, fsync, IPC, and cloud traffic.
`mutation_durable` and `batch_mutation_durable` include encryption and atomic
replacement/fsync using synthetic cached session keys; initial files are created
outside timings. The batch API applies related typed edits with one durable commit.
`browser_matching_warm` exercises saved-site matching, `audit_cold` includes
uncached strength evaluation, and `export_json_streamed` writes private temporary
exports. `search_cold_name` is a name search on a vault with no read indexes;
`edit_first_name_search` times a committed rename followed by the first name
search; `audit_warm` repeats an unchanged audit and `audit_one_change` audits
after a one-item edit (strength scores stay cached in both); `list_id_page` and
`list_name_page` fetch a 50-item middle page with facets; `import_external`
imports an unencrypted Bitwarden-style login export. Cold audits can make the larger benchmark sizes take substantially longer.
These cases use workload version 3; earlier baselines cannot be compared.

The desktop `gui_*` cases follow the Iced runtime loop with one retained
renderer and widget cache, at 480 px (compact) and 1440 px wide, 800 px high:
typing in the search field, typing an item name in the editor, wheel-scrolling
the list, toggling selections, and an unchanged pushed status heartbeat. An
input event reaches the previous frame's interface; when it (or a synthetic
keystroke) produces messages, `update` includes dropping the previous widget
tree, the app update and recomputing subscriptions, then `view` and `layout`
(`UserInterface::build`) follow. `response` is input through layout, the CPU
cost before drawing; `draw` and `rasterize` (a full software-rendered
screenshot, without the window's damage tracking) are reported separately.
`gui_first_list` runs a real server in a sandboxed child process and measures
the list request made after unlocking until the first items are laid out;
`gui_full_list` ends when every item is loaded. Key derivation is excluded.
`gui_unlock_first_list` starts one step earlier: from submitting an unlock of a
key-file vault (no Argon2) until the first items are laid out, rebuilding the
view after every message as the window's event loop does, so it includes the
unlock bootstrap's status and first-page requests; `gui_unlock_first_reply` is
the wait for the first reply to reach the app.

The browser suite has two parts. The `dom_*_shadow_N` and
`controls_position_shadow_N` cases load production observer, detection and
control modules through the production packer (a benchmark-only build exposes
its module loader; shipped bundles do not) and replace button rendering with
classification counters. N open shadow roots (1, 9, 100) cover the former
eight-root snapshot cap. `controls_position` uses real production picker buttons
and times the animation-frame geometry reads and position writes.

The `extension_<phase>_<kind>` cases load the real unpacked extension in
Chromium (production manifest, bundle, isolated world, `all_frames` injection)
into script-free fixture pages: `no_form`, `login`, `checkout` (card, identity and
new-password fields, one form per 200 elements), `shadow` (20 declarative shadow
login forms) and `iframes` (20 same-origin frames). Phases are the page `load`
(to 500 ms after the load event) and, per round of ten, `attributes` (class and
style churn), `structural` (subtree replacement) and `text` (character data).
The primary timing is CPU sampled at 100 µs whose JavaScript stack contains an
extension frame, so native work the extension triggers (label lookup, forced
style and layout, hit testing, DOM writes) counts, while top-level script
compilation (no JavaScript frame yet) does not. CDP `ScriptDuration` was not
used because it omits content-script injection. `renderer_task_median_ns` adds
all renderer main-thread time, including the page's own parsing, style, layout
and paint, so moving work between tasks cannot hide its cost; compare both.
Each mutation phase starts after a forced garbage collection (CDP
`HeapProfiler.collectGarbage`), so a collection of garbage left by an earlier
phase is not charged to whichever phase the allocation schedule happens to put
it in; without this, a build that allocates less during load can appear
slower in a later mutation phase.
Load records also report injected script bytes. These workloads do not measure
the background service worker, native host or desktop UI.

`scripts/benchmark_extension_ui.cjs` measures the extension's own UI in
headless Chromium against the mock native host (`extension/e2e/native_host_mock.cjs`,
with `statusEvents` enabled as a current host has it), using synthetic accounts
only. Run it with the same one-at-a-time care as the E2E suite:

```bash
node scripts/benchmark_extension_ui.cjs --sizes 100,1000,10000 --samples 9 --output test-results/benchmarks/ui-before
```

Each size reports popup open-to-actionable (cold worker, warm worker, reopen,
retained view, after the idle lifetime), picker open, search filtering, arrow-key
highlighting, the 500 ms selection guard's remaining wait, and a repeat fill.
`*_in_page` rows are milliseconds from the page's navigation start until its list
is actionable, without Playwright's polling; the other rows are wall time seen
by the test. Chromium caps a native message at 1 MiB, so the 10,000-account size
(`*_renderer_fixture`) replaces only the listing inside the page and still runs
the production rendering code. The script refuses to finish if extension sources
change while it runs. It has workload version 1.

The benchmarks adapt their iteration counts to speed, so they cannot compare
allocation totals. For heap or CPU profilers, the ignored `profile_core_paths`
test (`crates/pm-core/src/vault/profile.rs`) runs a fixed number of iterations
of one workload on a synthetic 10,000-item vault. It also prints the sizes of
the main item types. Pick the workload with `PM_PROFILE_CASE`: `fixture`,
`search_cold`, `search_warm`, `audit_warm`, `mutation` or `duplicate`.

```sh
PM_PROFILE_CASE=search_warm cargo test --locked --release -p pm-core --lib \
  vault::profile::profile_core_paths -- --ignored --nocapture --exact
```

For a stack sampler, `profile_loop` instead repeats one benchmark-shaped
workload for `PM_PROFILE_SECS` seconds (default 10) on a vault of
`PM_PROFILE_SIZE` items (default 10,000). Pick the workload with
`PM_PROFILE_LOOP`: `serialize_full`, `search_cold`, `search_warm`,
`search_notes`, `search_cold_name`, `audit_one_change`, `mutation_durable`,
`export`, `import_portable` or `clone`.

Ignored Rust tests in `crates/pm-core/src/vault/benchmarks.rs` hold narrower opt-in comparisons
(search strategies, cursors and bulk edits). Run one by name with
release optimizations; `PM_BENCH_OUTPUT` appends JSON lines, so use a fresh file:

```bash
PM_BENCH_SIZES=100,1000,10000 PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=20 \
PM_BENCH_OUTPUT=test-results/simd-search.jsonl \
cargo test --locked --release -p pm-core --lib \
  simd_search_benchmarks -- --ignored --nocapture --test-threads=1
```

`storage_benchmarks` (`crates/pm-core/src/vault/persistence/log_benchmarks.rs`, suite
`storage`) runs transaction storage (`log_*`) on the core fixture: durable
single and two-item mutations, the same mutation in an attachment-heavy vault
(20 × 1 MiB), a durable import of 1,000 logins, a password edit, post-KDF unlock
(cached session key, so no Argon2), the first audit after an unlock with the
scores an earlier session kept (docs/storage-log.md, *Strength scores*), unlock with a
maximal 1024-frame log (the most an unlock replays; the byte bound is lifted
so that every fixture size reaches it), explicit compaction, a
full 1025-commit cycle including its compaction (divide by 1025 for the
amortized cost), and snapshot
materialization for sync. Fixture layouts are created outside timings. Run it like the command above with
`storage_benchmarks` as the filter.

Compare results only from the same machine and toolchain.

`mobile_latency_benchmarks` (in `crates/pm-core/src/vault/mobile_latency_tests.rs`) compares each
Android bridge fast path with the reference path it replaced, in the same build:
fill-request chips against the full autofill reply, list and status JNI replies,
request parsing, passkey listing, and pre-consent validation. Sizes are matching
logins (among 1000 others) or stored passkeys. Its "before" cases switch on a
test-only reference route (generic parser, generic envelope, runtime always entered):

```bash
PM_BENCH_SIZES=10,100,1000 PM_BENCH_SAMPLES=15 \
cargo test --locked --release -p pm-core --lib \
  mobile_latency_benchmarks -- --ignored --nocapture --test-threads=1
```

Its `hostname_chip_match_*` cases time the chip matcher alone: the full
choice list cut to a prefix (before) against the lazy match iterator that
builds no summaries (after).

`mobile_storage_benchmarks` (in `crates/pm-core/src/vault/mobile_storage_tests.rs`) runs on a
stored vault of `size` logins: biometric unlock (cached key, no Argon2)
reading the vault once against the reference route's second read, a one-item
save, and biometric unlock after that save. Run it like the command above with
`PM_BENCH_SIZES=1000,10000` and `mobile_storage_benchmarks` as the filter.

Android JVM tests print `MOBILE_BENCH` lines for the fake-timed unlock-to-list,
search-delay and passkey pre-consent flows; they assert only the ordering of the
work, not device timings.

Local IPC latency has its own opt-in runner, which builds release binaries and
runs them against a synthetic profile in a fresh temporary data directory:

```bash
node scripts/benchmark_ipc.cjs --samples 15 --output test-results/benchmarks/ipc-before
```

It reports `pm start` until ready, `pm new` until the vault is open and `pm unlock`
(both with production Argon2id parameters), whole `pm status`/`list`/`get`
processes, warm `status` and `getAutofillItems` messages through one `pm-bridge`
process, `status` while four `getAutofillItems` keep the bridge's bulk lane busy
(`native_status_during_bulk`), and raw authenticated request round trips from one and four
client threads (`examples/ipc_latency.rs`), both one-shot (`rpc_mixed_N_lanes`)
and over one persistent channel per thread (`rpc_mixed_N_lanes_persistent`).
CLI timings include process creation and output collection. Rows hold
individual sample latencies (median, p95, p99), unlike the batch means above.
`--bin-dir DIR` measures prebuilt `pm`, `pm-bridge` and `examples/ipc_latency` binaries
without building, so two builds can be run in alternating rounds; on a shared or
throttling machine, compare only interleaved runs. Starting the server runs with
ignored output: on Windows the detached server inherits `pm start`'s
inheritable handles, so a captured output pipe would stay open.

Whole-process save latency on a large vault has its own opt-in runner:

```bash
node scripts/benchmark_storage_cli.cjs --items 10000 --samples 25 --output test-results/benchmarks/storage-cli
```

It imports a synthetic CSV into a key-file vault and times `pm add` and
`pm update` processes against it (process creation, authenticated request and
durable save). `--bin-dir DIR`
measures a prebuilt `pm`.

Concurrent sync commits have a separate opt-in Go benchmark:

```bash
cd sync-server
go test -run '^$' -bench BenchmarkConcurrentSync -benchmem -benchtime=1s -count=3
```

It exercises the real handler, free-space admission, encryption-opaque snapshot
writes, retention, and fsync with concurrent writers editing distinct vaults.
Stored-vault counts vary independently from upload concurrency. No external
service is contacted. The in-memory vault index assumes this process
exclusively owns its storage directory (enforced by the server lock): startup
reads and verifies every vault once, and each commit updates its own entry.

`BenchmarkUploadV2` (upload workload version 2) adds 64 KiB, 1 MiB and 8 MiB
bodies in three modes: `single` (sequential commits to one vault), `distinct-16`
(16 concurrent writers, one vault each), `same-vault-16` (16 simultaneous
uploads of one base, exactly one wins the compare-and-swap; the rest get 412).
Besides
ns/op it reports `commits/s` and per-request `p50-ns/request`/`p95-ns/request`.
Compare it only between branches on the same machine and filesystem:

```bash
cd sync-server
go test -run '^$' -bench BenchmarkUploadV2 -benchmem -count=5 -timeout 60m
```

`BenchmarkSyncDelta` compares one sync's server cost with full snapshots (every
sync before delta chains) and with delta records: commits of a full snapshot
of an encrypted 1,000- or 10,000-item vault against one-item and 100-item
deltas, the matching downloads, and a no-change check (`304`):

```bash
cd sync-server
go test -run '^$' -bench BenchmarkSyncDelta -benchmem -count=5
```

The end-to-end `sync` suite (`sync_benchmarks`, `crates/pm-core/src/vault/sync_benchmarks.rs`)
runs two devices against a real `pm-sync` (`PM_SYNC_BIN`) on loopback behind a
byte-counting proxy, with the core fixture: a no-change sync, and a one-item and
a 100-item change timed from the sender's sync until the receiver has applied
it. It reports wire bytes up and down per operation (`*_bytes_up`,
`*_bytes_down`) next to the timings. It uses only engine APIs that predate
delta sync, so for a baseline copy the file into an older checkout (with its
`mod sync_benchmarks;` line in `crates/pm-core/src/vault/sync.rs`) and build that checkout's
server:

```bash
(cd sync-server && go build -o /tmp/pm-sync .)
PM_SYNC_BIN=/tmp/pm-sync PM_BENCH_SIZES=1000,10000 PM_BENCH_OUTPUT=test-results/sync.jsonl \
cargo test --locked --release -p pm-core --lib sync_benchmarks -- --ignored --nocapture --test-threads=1
```

Snapshot commits use the v2 record layout (see `sync-server/snapshot_store.go`
and docs/cloud-sync-admin.md): a commit to an existing vault fsyncs its record
and head at the same time, then the directory.

Reports go to a new directory under `test-results/benchmarks/` (gitignored), with
per-suite logs/JSONL, a machine/runtime/build manifest and source fingerprint, and
`summary.json`. A run fails if relevant source files change while it executes. Each row contains median, p95 and minimum **sample means**, raw
sample means in execution order, and iteration counts; p95 is not individual-request tail latency.
The harness calibrates batch lengths, uses `black_box` in Rust, and keeps all data
synthetic. It neither reads personal vaults nor sends requests to external services.

`--baseline` writes `comparison.json` (negative changes mean faster), rejects
incompatible workload versions/build profiles, and requires all current cases in
the baseline. Compare several runs on the same machine, browser/toolchain, power
settings, and background load. Report differences are descriptive, with no
statistical-significance claim or automatic timing regression threshold. Bump
`workload_version` in the runner when changing fixtures or measurement semantics.
