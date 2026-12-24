# Password Manager

A local-first password manager with an Iced desktop GUI, a Rust CLI, a
Chrome/Chromium/Firefox browser extension, and a native Android app. One desktop `pm`
executable provides the GUI, CLI, and independent background server. The Android
APK embeds the same Rust vault library. Vaults use Argon2id key derivation and
XChaCha20-Poly1305 encryption.

- Store logins, secure notes, payment cards, identities, Wi-Fi credentials,
  software licenses, SSH keys, and API secrets, with multiple URLs and custom fields;
  organize them with tags and favorites, change several at once, and attach small
  encrypted files.
- Generate passwords or passphrases; search, filter, and audit logins, API
  secrets, and Wi-Fi passwords for weak, reused, duplicate, stale, or breached
  passwords and missing authenticators.
- Use TOTP/HOTP codes and experimental Duo passcode and manual Push enrollment.
- Serve Ed25519 SSH keys to `ssh` and `git` through a built-in SSH agent
  (Linux, macOS and Windows; opt-in).
- Create and use passkeys from the browser extension (ES256, shared with Android).
- Autofill logins, cards, identities, and OTP codes; generate signup passwords
  and save credentials through site-scoped desktop browser prompts. Manage vaults
  in the desktop app, CLI, or Android app; Android autofills passwords, TOTP,
  payment cards, and identities.
- Recover password history and deleted entries; import/export CSV or portable
  JSON, preview import conflicts and data loss, and create encrypted full-vault backups.
- Keep stable entry IDs, timed clipboard cleanup, and inactivity/system-event locking.

[User guide](docs/user-guide.md) · [Command reference](docs/commands.html) ·
[Contributor guide](docs/development.md) · [Security policy](SECURITY.md) ·
[All documentation](docs/README.md)

Android: [build and install](android/README.md) · [daily use](docs/user-guide.md#android-app) ·
[implementation status and device checks](docs/mobile-implementation.md).
Build your own APK for 64-bit Android 9+ (credential provider: Android 14+);
iPhone support is planned. There is no app-store publication.

## Installation

Build with a current stable Rust toolchain and a native C/C++ toolchain
(MSVC on Windows).

Linux desktop builds also need pkg-config and the Fontconfig/FreeType development
packages (`pkg-config libfontconfig1-dev libfreetype6-dev` on Debian/Ubuntu,
`pkgconf fontconfig freetype2` on Arch). CLI-only builds do not need these packages.

Build the desktop executable with:

```bash
cargo build --release --locked
```

Add `target/release` to `PATH`, or use the full path to `pm` (`pm.exe` on Windows).
The build also produces `pm-bridge`, the browser extension's native-messaging
host; keep it beside `pm`. Release archives include both prebuilt binaries and
the extension. Keep them at a stable path before registering the browser bridge.

For upgrades, run `pm native-host update` using the new executable, restart the
server, and reload the extension; after upgrading from a release without
`pm-bridge`, run `pm native-host install` once instead. On Windows, fully close
the browser first: the bridge is a copy that must be refreshed **after**
rebuilding.
See [installation and upgrade troubleshooting](docs/user-guide.md#installation)
and [shell completions](docs/user-guide.md#shell-completions).

## Quick start

Run `pm` with no arguments to open the desktop vault manager. It starts or
connects to the background server; closing the window leaves the server running,
with inactivity and system-event locking still active. The
[desktop guide](docs/user-guide.md#desktop-interface) covers vault editing,
Tools/Settings, platform shortcuts and icons. Use `pm gui` to open it explicitly,
`pm --help` for CLI usage, or
`cargo build --release --locked --no-default-features` for a CLI-only build.

For the terminal workflow:

```bash
pm new --name Personal
pm add --name "Example account" --username alice --url https://example.com
pm view
pm get "Example account" --copy
pm lock
pm unlock
```

`pm new` prompts twice for a master password, names the vault on this device,
and opens it (add `--locked` to leave it locked). New passwords must be at least
14 characters and pass a predictability check. Item secrets are entered through
hidden prompts; scripts can pipe them with `pm --password-stdin …`. `get` hides
secrets in its output and copies the password only with `--copy`, clearing the
clipboard after the configured timeout.

Use `pm status` to check the server and `pm kill` to stop it. The server holds
one unlocked vault at a time. With several vaults, `pm vaults` lists their names
and files; open one with `pm unlock --vault NAME` or configure a default vault.
A key file finds its own vault.
External-key vaults are also supported; keep keys outside application data and
separate from the vault. See [vault creation](docs/user-guide.md#create-your-first-vault).

## Common commands

```bash
pm genpass --length 24 --include-ambiguous --copy
pm genpass --passphrase --words 7 --separator "."
pm search github --sort name
pm update --id 3 --password
pm audit --stale-days 365 --require-totp
pm totp set --id 3
pm totp show --id 3 --copy
pm delete --id 3
pm trash
pm restore --id 3
pm backup create --path vault.pmbackup
```

Deletion moves entries to encrypted trash; purging and whole-vault deletion are
permanent. Encrypted backups preserve the complete vault and recovery state.
CSV and portable JSON exports contain **plaintext secrets**; CSV omits OTP/Duo
credentials, and portable JSON includes sensitive authenticator and history data.
Review [backup and import/export guidance](docs/user-guide.md#importexport) before use.

Run `pm <COMMAND> --help` or open the [complete command reference](docs/commands.html)
for flags and examples. The [user guide](docs/user-guide.md) covers typed items,
custom fields, history, rekeying, authenticators, Duo Push, and scripted JSON output.

## Cloud sync

Optional self-hosted sync stores encrypted vault snapshots on a small Go server
and supports downloading existing vaults onto a new device. Install the server
separately, issue a credential per device, and connect with
`pm sync connect https://SERVER --token-file TOKEN_FILE`. Sync is opt-in for
each vault on every client: run `pm sync enable` for an unlocked vault (or turn
it on in the desktop or Android sync settings). See the
[cloud sync setup and current limitations](docs/cloud-sync.md).

## Browser extension

1. Load `extension/` as an unpacked extension in Chrome, Chromium, or Helium.
   For Firefox 128+, build `extension-firefox/` with
   `node scripts/package_extension.cjs --browser firefox DIR` (release archives
   include it), load it, and run `pm native-host install --browser firefox`;
   see [Firefox setup](docs/user-guide.md#firefox).
2. Turn on browser integration in the desktop app (**Settings → Browser &
   service**), or run:

   ```bash
   pm native-host install --browser chrome
   ```

   The extension's ID is fixed by its manifest, so no ID needs copying. Use
   `--browser chromium` or `--browser helium` as appropriate, then reload the
   extension. On Windows, fully exit and reopen Helium after registration.
3. Unlock a vault in the desktop app or CLI. The toolbar popup lists the logins
   saved for the current site, fills one into the page, copies usernames,
   passwords, and one-time codes (the desktop service clears the clipboard
   afterwards), and can save a new login with a generated password. The key
   button beside a login field, or `Ctrl+Shift+L`, opens the secure account
   picker.

Autofill and save prompts operate on HTTPS pages. Credentials match saved
origins, including scheme and port; subdomain sharing requires an explicit
wildcard URL. See the [browser guide](docs/user-guide.md#browser-extension) for
matching rules, signup generation, card/identity fields, and recovery after an
uncertain save. [Duo Push](docs/user-guide.md#duo-push) requires separate enrollment
and an explicit decision for each request.

## Configuration

The following defaults and commands apply to the desktop/CLI service. Android
has independent [mobile preferences](docs/user-guide.md#android-preferences).

```bash
pm config
pm config --length 24 --clipboard-timeout 30 --unlock-timeout 15m
pm config --password-history-limit 20 --trash-retention-days 30
```

See [configuration defaults and recovery settings](docs/user-guide.md#configure-settings),
[data locations and environment overrides](docs/user-guide.md#configuration-and-data-locations).
Use consistent absolute overrides for the CLI, server and native host.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security limits, and private
vulnerability-reporting process.

Clipboard history can retain secrets, and CLI-generated copies have independent
cleanup timers that server locking does not cancel. See
[clipboard behavior](docs/user-guide.md#clipboard-behavior).

Upgrade the CLI, native host, and extension together. Older development vault
formats require a verified portable export/import using the original binary;
there is no automatic migration. If a mutation reports an uncertain outcome,
inspect vault state before retrying.

## Contributing

Run the shared Rust and extension validation from the repository root
(Node.js 26.7 or newer):

```bash
npm ci
npm run validate
```

The [contributor guide](docs/development.md) covers architecture, browser tests,
coverage, generated extension bundles and command contracts, and manual release
packaging. See the [fuzzing guide](fuzz/README.md) for fuzz targets and reproduction.

Android builds, JVM tests/lint, and isolated emulator/phone checks are separate;
follow [Android development](docs/development.md#android-development).

## Third-party assets

The desktop app's icons come from a small subset of Google's
[Material Icons](https://github.com/google/material-design-icons)
(`assets/material-icons.ttf`), used under the Apache License 2.0; see
`assets/LICENSE-material-icons.txt`. `scripts/subset_icon_font.py` regenerates the
font and `crates/pm-desktop/src/gui/icon_chars.rs` together when an icon is added.
Its text font is [Fira Sans](https://github.com/mozilla/Fira) 4.203 Regular
(`assets/FiraSans-Regular.ttf`, the copy Iced ships), used under the SIL Open
Font License 1.1; see `assets/LICENSE-fira-sans.txt`.
