# Documentation

| Start here | Contents |
| --- | --- |
| [Project overview](../README.md) | Supported clients, desktop installation and quick start. |
| [User guide](user-guide.md) | Desktop and terminal workflows, Android daily use, extension behavior and recovery. |
| [Android build and setup](../android/README.md) | Building and installing the APK, fingerprint unlock, autofill, passkeys, sync and isolated tests. |
| [Mobile implementation status](mobile-implementation.md) | Implemented features, parity with the desktop, and the device checks a release still needs. |
| [Command reference](commands.html) | Generated CLI commands/options; regenerate from Clap rather than editing generated HTML. |
| [CLI/desktop/Android feature map](gui-cli-parity.md) | Routes for shared operations and platform-specific differences. |
| [Cloud sync setup](cloud-sync.md) | Connect desktop/phone clients, enable/download vaults and troubleshoot credentials/connectivity. |
| [Cloud CLI walkthrough](cloud-sync-cli.md) | Terminal connection, download, status and conflict resolution. |
| [Cloud administration](cloud-sync-admin.md) | Server deployment, device enrollment/revocation, storage limits, updates and recovery. |
| [Security policy](../SECURITY.md) | Threat model, Android trust boundaries, known limits and vulnerability reporting. |
| [Contributor guide](development.md) | Architecture, build/testing, CI, Android development, releases and benchmarks. |
| [Fuzzing](../fuzz/README.md) | Parser targets, pinned toolchain, synthetic seeds and reproductions. |
| [Icons/assets](../assets/README.md) | Desktop/extension icon sources and regeneration. |

Patched dependencies are upstream crates.io releases plus the patches in
`vendor/patches/` ([how they are generated, checked and audited](../vendor/README.md));
each crate's `vendor/patches/<crate>/README.md` explains its patches. The README
and changelog files inside the generated `vendor/<crate>/` trees are upstream's.

The desktop/CLI workspace version, the local protocol version, the encrypted
vault format and the Android app version are independent. Passing automated tests
is not the same as device acceptance: Android passkey-provider use needs Android
14+, and real browser autofill, fingerprint changes, two-device recovery and
release-signed upgrades are checked on hardware as described in the
[mobile status](mobile-implementation.md#remaining-device-acceptance-sequence).
An iPhone client is planned but not started.
