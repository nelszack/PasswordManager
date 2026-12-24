# Android app

The Android client embeds `pm-mobile` and calls the existing Rust vault library
in process. It does not connect to the desktop's local socket. Password, card, and
identity autofill requires 64-bit Android 9+, and the password/passkey credential provider requires Android
14+. No Google Play services dependency or store publication is required.

The app version lives in `android/app/build.gradle.kts`, independent of the
desktop/CLI version. Automated tests use synthetic data on emulators; see the
[implementation status and device acceptance checks](../docs/mobile-implementation.md)
and the [daily-use guide](../docs/user-guide.md#android-app).

## Build

Install JDK 21, Gradle 8.13, Rust, CMake, the Android SDK platform 36, build tools
35.0.0 and 36.0.0, platform-tools, and NDK 28.2.13676358. Set `JAVA_HOME`,
`ANDROID_HOME`, and optionally `ANDROID_NDK_HOME` and `GRADLE`. Add CMake to PATH.
The build helper supports Linux and macOS. Windows can install the resulting APK
using ADB; the helper does not build Android JNI libraries on Windows.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
python3 scripts/build_android.py
```

The result is `android/app/build/outputs/apk/debug/app-debug.apk`. To build only
the ABI your device uses (most phones are ARM64), use `--abi arm64-v8a`; x86_64 is
for emulators. Release builds are arm64-v8a only. The script builds JNI libraries first, then
assembles the APK and runs Android unit tests and lint. Signing-key environment
values are consumed by Gradle and never passed as command-line arguments.

## Install and update

Enable developer options and USB debugging on your phone, connect it, and approve
your computer's debugging key. Then:

```sh
adb devices
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

`python3 scripts/build_android.py --install` combines the steps. The phone's
package installer can also open a downloaded/copied APK after you enable
installation from that source. USB/ADB is the tested installation path.

### Wireless updates (no cable)

Android 11+ supports wireless debugging. The phone must be on Wi-Fi (Android
disables wireless debugging on mobile data) and reachable from the computer:
either on the same local network, or connected to a VPN or mesh network (such as
Tailscale or WireGuard) that the computer can also reach. If you use a VPN app,
keep it connected while updating, for example by disabling battery optimization
for it or enabling it as the *Always-on VPN*.

Pair once. On the phone, open *Developer options → Wireless debugging → Pair
device with pairing code*, then run:

```sh
"$ANDROID_HOME/platform-tools/adb" pair <phone-ip>:<pairing-port> <code>
```

To update, turn Wireless debugging on and run one of:

```sh
python3 scripts/build_android.py --abi arm64-v8a --device <phone-ip>  # build, then install
python3 scripts/build_android.py --install-only --device <phone-ip>   # reinstall the last build
```

The script asks for the port shown on the phone's Wireless debugging screen
(it changes every time the setting is toggled; pass `HOST:PORT` to skip the
prompt). Setting `PM_ANDROID_DEVICE` to the phone's address lets `--install` and
`--install-only` use it by default. Wireless debugging gives full device
control to any paired computer, so turn it off after updating.

Update by installing a higher-version APK with the same package identity and
signing key. Do not uninstall to update: uninstalling removes the local vault and
device keys. Export an encrypted vault or verify sync before changing signing keys.

For long-term use, generate and back up a dedicated release signing key outside
the repository, and store its passwords somewhere safe.

```sh
keytool -genkeypair -keystore /absolute/private/path/pm-android.jks \
  -alias password-manager -keyalg RSA -keysize 3072 -validity 10000
```

Set `PM_ANDROID_KEYSTORE`, `PM_ANDROID_STORE_PASSWORD`, `PM_ANDROID_KEY_ALIAS`, and
`PM_ANDROID_KEY_PASSWORD` in your local environment, then run:

```sh
python3 scripts/build_android.py --release
```

The debug and release signatures differ. Use release signing from your first
long-term installation. Never commit or upload signing keys or their passwords.

## Setup

Follow the [Android daily-use guide](../docs/user-guide.md#android-app) for vault
creation/import/download, external keys, biometric setup and system-provider settings.
The [Android threat model](../SECURITY.md#android-client) defines biometric,
caller/origin, hostname-picker and autofill-grant restrictions. No AccessibilityService
is used; browser origins require the bundled release-signer allowlist.

## Vault management and recovery

See [find, edit, and recover items](../docs/user-guide.md#find-edit-and-recover-items)
and [mobile preferences](../docs/user-guide.md#android-preferences) for the
Vault/Tools/Settings workflows, backups, rekeying and sync conflicts.

## Keyboard autofill interaction

See [fingerprint unlock and autofill](../docs/user-guide.md#fingerprint-unlock-and-autofill)
for inline suggestions, account choice, TOTP, signup passwords and card/identity fields.

## Passkey behavior

See the [Android security model and passkey limitations](../SECURITY.md#android-client).

## Sync and recovery

See [Android vault setup and recovery](../docs/user-guide.md#find-edit-and-recover-items)
and the [cloud-sync guide](../docs/cloud-sync.md). TLS-companion packaging is documented
under [Android development](../docs/development.md#android-development).

## Verification

See [the acceptance checklist](../docs/mobile-implementation.md). A successful APK
build is distinct from physical-phone verification of autofill, biometric
invalidation, HTTPS passkeys, and installation/upgrades.

The JNI adapter fixes its storage root at the first native call and keeps it
for the process lifetime, and the app makes such a call as it starts. The test
APK therefore runs under `SyntheticTestRunner`. Before the application is
created it closes `NativeGate`, which every native entry that can reach storage
(`NativeBridge.request` and `requestBytes`) passes first; in the app the gate is
never closed. On a background thread (loading the native library can outlast
the process start timeout on a cold emulator), the runner binds a fresh
`cache/synthetic-storage-*` directory through `NativeBridge.bindStorage`, the
only call allowed past a closed gate. `SyntheticStorage.verify` checks that a
uniquely named probe file in that directory is what native storage lists. Only
then does the gate open and do tests start; otherwise the process ends with the
gate still closed. App threads that reach native code during startup (the app's
own startup work, the autofill and credential services) wait at the gate, so
native requests from tests and from app code (which names the real
`files/vaults`) stay in synthetic storage. The gate closes before
`Application.onCreate` but after content providers are created, so a content
provider must never reach native code from its `onCreate`. Test cleanup (`SyntheticStorage.remove`) deletes only inside
the app's cache and never follows a symbolic link. `StorageIsolationTest` checks
all of this, including service-style native calls fired during startup. One race remains, by design: code running as the app that swaps a
cache directory for a link mid-delete could redirect that delete. Cleanup
detects such a change afterwards and fails the run (Android has no
descriptor-relative deletion). Tests that open files themselves are outside this guard; keep test code
away from `files/`.
Run each isolated class in a separate instrumentation process with the target
app force-stopped first. `MobileIntegrationTest` and `CredentialEntryTest` (which
changes app settings) are **emulator-only**. So is `SyncCredentialKeyTest`, which
uses the app's real sync-credential keys and sets and clears a test screen-lock
PIN; it fails at once on a device that already has a screen lock.
Never run the complete instrumentation suite against a personal phone.

Test APKs built before `SyntheticTestRunner` existed (they name
`androidx.test.runner.AndroidJUnitRunner`) did **not** isolate storage: their
"cache-only" classes ran against the app's real vault directory. Never run
those on a phone. Phone-safe class lists only apply to test APKs with this
runner; an instrumentation command that still names the old runner fails to
start instead of running.

The JNI integration tests create and remove synthetic vaults. Run them only on
an isolated emulator after building the app. Set `ANDROID_SERIAL` to that emulator:

If the JNI build selected one ABI, pass the same `-PpmAbis=...` to Gradle below;
the default expects both `arm64-v8a,x86_64`. Gradle does not rebuild Rust itself.

```sh
gradle -p android :app:assembleDebugAndroidTest
adb -s "$ANDROID_SERIAL" install -r android/app/build/outputs/apk/debug/app-debug.apk
adb -s "$ANDROID_SERIAL" install -r android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$ANDROID_SERIAL" shell am instrument -w \
  -e class dev.nelszack.passwordmanager.MobileIntegrationTest \
  dev.nelszack.passwordmanager.test/dev.nelszack.passwordmanager.SyntheticTestRunner
```

These tests verify the packaged Rust library, encrypted persistence, cached-key
unlock policy, Android manifest protections, and WebAuthn signatures independently
using Android's crypto implementation. They do not simulate a fingerprint sensor
or prove real-browser autofill behavior.

To diagnose HTTPS connectivity on a connected device without opening its vaults
or saved credential, build/install the test APK and run only the opt-in transport
test. It uses an isolated cache directory and a dummy token; success means the
server returned the expected unauthorized response through the app's Rust stack.

```sh
adb shell am instrument -w \
  -e class dev.nelszack.passwordmanager.SyncConnectivityTest \
  -e syncServer https://YOUR-SERVER:8443 \
  dev.nelszack.passwordmanager.test/dev.nelszack.passwordmanager.SyntheticTestRunner
```

Run `BiometricUnlockTest` alone in a fresh instrumentation process to check
callback errors, cancellation of stale callbacks, and clearing rejected setup
material. It primes Rust storage into a temporary cache directory and never
opens personal vaults. Add `-e interactiveBiometrics true` and keep the device
unlocked to exercise enrollment and unlock with two real fingerprint prompts
against a synthetic vault. The test removes only its temporary biometric key.

```sh
adb shell am instrument -w \
  -e class dev.nelszack.passwordmanager.BiometricUnlockTest \
  -e interactiveBiometrics true \
  dev.nelszack.passwordmanager.test/dev.nelszack.passwordmanager.SyntheticTestRunner
```

`AutofillHostnameTest` also runs alone in a fresh process with isolated cache
storage. It verifies the packaged Rust hostname picker exposes no passwords,
rejects lookalike hosts and locked requests, and preserves exact-port secret
checks after a saved address is selected:

```sh
adb shell am instrument -w \
  -e class dev.nelszack.passwordmanager.AutofillHostnameTest \
  dev.nelszack.passwordmanager.test/dev.nelszack.passwordmanager.SyntheticTestRunner
```

`AutofillSessionLifecycleTest` runs alone against a synthetic cache-only vault
and a non-exported debug fixture activity. It verifies that a completed handoff
retains the native unlock, while cancellation, opening management, and explicit
lock revoke it. JVM tests cover caller/site isolation, expiry, and verification
field recognition. No fingerprint or personal vault is needed for these tests.

Run `AutofillPresentationTest` and `AutofillDirectFillTest` separately, each in
a fresh instrumentation process with the device unlocked. The first checks inline
style negotiation and the secure sheet's size. The second opens test-only
synthetic login and sign-up forms in the test APK and taps suggestions through
Android's autofill framework: a named account must fill without another picker,
and **Use a strong password** must fill matching new and confirmation fields. Both bind Rust
to temporary cache storage before launching UI. They do not exercise a personal
vault or prove that a particular browser/keyboard renders inline suggestions.
On a fresh emulator, first select this app as the autofill service
(`adb shell settings put secure autofill_service
dev.nelszack.passwordmanager/.VaultAutofillService`) and disable the default
keyboard (`adb shell ime disable
com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME`):
Gboard shows suggestions inline in its own strip, where `AutofillDirectFillTest`
cannot see them.
Do not run these isolated classes together: the JNI storage path is cached for
the lifetime of the process. After testing, force-stop the main app and remove
only `dev.nelszack.passwordmanager.test`; reopening the main app then restores its
normal private storage path. Never clear the main app's data for these checks.

`MobileParityNativeTest` runs alone with JNI bound to a synthetic cache directory.
It covers typed metadata, history/trash, authenticators, backup/import/export,
key-file creation/rekey, privilege checks and passkey-data preservation on the
installed ABI. `MobileParityTest` separately drives native management screens and
uses a non-exported debug document provider plus an intercepted document picker;
it also saves a multi-line private key and replaces a vault's encryption key.
`ListPerformanceTest` covers the vault list, including its sort orders and changes
to several selected items.
It never browses user files, accesses personal vaults, changes stored connection
credentials or uploads fixture records. These tests do not replace actual system
picker, interactive biometric, Google MFA or live Duo provider acceptance.

`MobileRedesignTest` separately exercises the actual vault screens using a
cache-only synthetic vault and a debug-only activity that disables post-edit
sync. It checks search/type filters, secret visibility, settings cancellation,
draft protection and failed-save recovery. Run it alone in a fresh process like
the other isolated UI tests. Optional `uiTheme` (`light`/`dark`) and `uiScale`
arguments affect only the fixture activity. Screenshot capture (`captureUi true`)
is restricted to the isolated emulator; normal app and phone-test windows retain
their screenshot protection.

The cache-only hostname, parity, redesign, presentation, direct-fill, session and
biometric suites share `SyntheticVaultRule`. It verifies the process's
synthetic storage before any test runs, tracks activities, settles queued work,
locks and deletes only that synthetic directory, including after partial test
failure. It rejects a second isolated class in the same process because JNI
retains its first directory.
`SyntheticScreen` shares native widget lookup/navigation between the two
management UI suites; their behavior assertions remain in the individual tests.

The browser signer list in `app/src/main/assets/trusted-browsers.json` is a snapshot
of Google's publicly documented
[privileged app allowlist](https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json).
Only release fingerprints are trusted. Updating that list is a reviewed source change.
