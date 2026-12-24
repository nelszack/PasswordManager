# Mobile implementation status

This checklist tracks the Android client against the desktop and CLI. A checked
box means the feature is implemented and covered by source, build or synthetic
tests. It does not mean the feature has been accepted on real hardware: device
checks are listed separately in the
[remaining device acceptance sequence](#remaining-device-acceptance-sequence).
Never use a personal vault in tests.

Release acceptance needs those device checks. Legacy Chrome autofill can use an
explicit exact-hostname account/address picker when Android omits the page port;
that mode cannot verify the current port. Other browsers require a full native
origin. Do not assume every browser is compatible before testing it.

## Agreed scope

Android first; iPhone later. A native vault app and website autofill are required.
There is no hosted web vault. Existing desktop vaults and the encrypted snapshot
sync server remain the source of interoperable vault data. The app is distributed as
an APK signed with your own key, installable by USB/ADB or Android's package
installer; it is not published to an app store.

The requested mobile target is near parity with the CLI and desktop GUI for
user-facing vault operations. Android should be usable independently for daily
management and recovery, rather than requiring a desktop for missing tools.
Desktop process control, shell completion, native-messaging registration, and
Linux shortcuts are platform-specific and do not need mobile equivalents.

## Shared vault and compatibility

- [x] A mobile API uses the existing Rust encryption, vault format, entry rules,
  generators, OTP implementation, and sync protocol without a desktop daemon.
- [x] Open existing password and external-key vaults; create password vaults.
- [x] List/search, reveal/copy, create/edit/delete all eight supported item types, including multiple URLs and custom fields.
- [x] Keep keys and secrets out of logs, debug formatting, and error messages.
- [x] Locked operations fail; lock drops decrypted entries and session keys.
- [x] Existing desktop clients preserve passkeys across edits, sync, and backups.
- [x] Portable exports preserve passkeys; lossy CSV exports explain omissions.
- [x] Regression tests use synthetic vaults and verify desktop/mobile compatibility.

## Android application and lifecycle

- [x] Native Android project packages the Rust library and has reproducible build instructions.
- [x] All vault files live in app-private storage; cloud backups and screenshots are disabled.
- [x] Unlock, vault selection, search, editing, generator, OTP and explicit lock UI.
- [x] Management locks after the configured `leave_lock_seconds` delay when backgrounded
  (default 30 seconds; zero locks immediately). Returning before the delay expires preserves
  the session and drafts. Screen lock and the configured inactivity timeout clear the session
  immediately. Leaving an incomplete Autofill handoff locks immediately; a completed handoff
  may retain the bounded same-site grant described below.
- [x] Long-running encryption and network operations run off the main thread.
- [x] Vault state has its own Rust mutex, held only for local steps. Sync, Duo push and
  breach-check network transfers run between a snapshot/prepare step and an apply step that
  re-checks the unlock session (and, for sync, the engine's file/checkpoint digest), so they
  never block autofill or passkey requests. Autofill and credential-provider service requests
  (including form parsing) use their own thread; asset-link checks use another. A passkey
  request's asset-link check starts while the user unlocks and is joined before consent.
- [x] Unlocking opens the local list at once; the startup sync follows in the background and
  reloads the list only if it changed the vault.
- [x] Passkey creation and saves from other apps return their result first; a coalescing
  follow-up sync then runs on a separate thread. It snapshots the encrypted vault while still
  unlocked and may finish that upload after the app locks; anything it would apply still needs
  the same unlock session, so a download waits for the next unlock.
- [ ] Verify on a device that autofill stays responsive during a slow sync and that a
  follow-up sync after a passkey/password save reaches the server.
- [x] Import an existing encrypted vault and external key through Android's file picker.
- [x] Export encrypted backups and inspect all imported item types without data loss.

## Mobile usability

- [x] Consistent Vault/Tools/Settings navigation, Back and Lock actions, and progress feedback.
- [x] Live search, scrollable type filters, readable account rows and clear empty states.
- [x] Group item details with explicit reveal/hide and copy actions; hide secrets initially.
- [x] Keep editor Save/Cancel reachable, confirm draft discard and retain inputs on failed saves.
- [x] Group settings with readable values, units, explanations, valid ranges and edit validation.
- [x] Support Android light/dark appearance, larger text and keyboard/system-bar insets.
- [x] Discard stale screen callbacks after navigation without weakening background locking.

## Biometric unlock

- [x] Enable only following successful password/key unlock and explicit opt-in.
- [x] Wrap the vault key with an Android Keystore authentication-per-use key that also requires an unlocked device, in StrongBox when available.
- [x] Carry the vault key, typed passwords and key files across JNI only as wiped byte arrays, never as Java strings.
- [x] BiometricPrompt authorizes the actual unwrap operation using a CryptoObject.
- [x] Require strong biometrics; device PIN fallback is not enabled implicitly.
- [x] The protected material is the vault's data key and vault ID: it opens only that vault,
  survives saves and compaction, and is stale after a data-key rotation. The app also retires
  the enrollment after an in-app credential change (UI policy; the data key is unchanged).
- [x] Disable/invalidate the protected copy after enrollment changes or user disable.
- [x] Original password/key remains the fallback; biometric data never leaves Android.
- [ ] Verify enrollment, cancellation, biometric failure, process restart, and invalidation on a device.

## Password autofill and saving

- [x] Register an Android AutofillService with system-controlled access.
- [x] Negotiate Android inline keyboard suggestions with dropdown fallback, expose only an unlock chip while locked, and provide account chips only within an authorized site session.
- [x] Use a secure compact bottom sheet for unlock/account choice, automatically offer configured biometrics, and fill directly after tapping a current named account suggestion.
- [x] Keep secrets out of suggestion datasets until selection, revalidate account/vault/site metadata on tap, and return stale suggestions to the chooser.
- [x] Parse username/password fields including nested browser structures.
- [x] Require an explicit account choice and unlock before releasing credentials.
- [x] Reuse a completed autofill unlock for the same caller/site for up to five minutes; revoke on expiry, cancellation, non-completed backgrounding, management access, screen-off, explicit lock, or restart.
- [x] Recognize explicit verification-code fields and fill fresh site-matched TOTP codes; support code-only entries and never consume HOTP counters.
- [x] Offer explicit copy actions for username, password, and fresh verification codes, with sensitive clipboard metadata and bounded, ownership-checked clearing.
- [x] Match HTTPS websites using the existing origin policy when full origins are available; reject HTTP and ambiguous origins.
- [x] Trust browser-reported origins only from verified browser package certificates.
- [x] Preserve origin ports using a native browser address-bar value. Never trust HTML URL attributes.
- [x] When release-signed Chrome supplies only a hostname, require vault unlock (or the bounded same-site grant above) and explicit exact-hostname login/address selection; display saved ports and reject wildcard/parent/sibling matches. This user-approved mode cannot verify the current page's port and does not change desktop origin checks.
- [x] Native-app matching binds saved approval to package name and signing certificate.
- [x] Offer save/update after submission with an explicit confirmation and duplicate handling.
- [x] On sign-up and change-password forms, offer **Use a strong password**, filling the new and confirmation fields from the saved generator settings like the browser extension; it needs no unlock.
- [ ] Verify Chrome multi-step logins, iframes, cancellation, wrong origins and offline filling on a device.

## Passkeys

- [x] Generate ES256/P-256 credentials using a maintained cryptographic implementation.
- [x] Encrypt private key material inside the vault; synchronize and back it up with the vault.
- [x] Validate RP ID, origin, challenge, user handle, supported algorithms, and exclusions.
- [x] Construct WebAuthn registration responses with COSE public keys and `none` attestation.
- [x] Construct signed authentication responses with UP/UV and backup flags.
- [x] Use discoverable credentials, allowCredentials filtering, correct user handles,
  and a synchronized-credential signature counter policy.
- [x] Verify assertion signatures in tests using the registration public key.
- [x] Android 14+ CredentialProviderService supports create/get password and public-key credentials.
- [x] Obtain the final caller identity from Android; accept delegated browser origins only through a trusted signer allowlist.
- [x] Validate native app to RP association through Digital Asset Links before passkey creation/use.
  Verdicts are cached in memory (authorized for an hour, refused for three minutes; network
  failures are not cached); signer digests are cached until the calling package's version or
  install/update time changes; the trusted-browser list is parsed once per process.
- [x] Listing and registration read only passkey identities (never private keys) and skip a
  damaged record instead of failing; sign-in loads and fully validates only the selected record.
- [x] User verification and explicit consent precede every passkey operation.
- [x] Cancellation and excluded/unsupported credentials return the appropriate provider errors.
- [x] List and delete passkeys without exposing private key material in the normal interface.
- [x] Preserve passkeys on portable JSON import/export; warn about unsupported external passkey formats.
- [ ] Test registration and sign-in with a real HTTPS relying party on Android.

## Sync and migration

- [x] Configure HTTPS sync endpoint and a per-device credential stored encrypted by Android Keystore.
- [x] Surface underlying transport errors and explain that failed first connections require re-entering the cleared device credential.
- [x] Package the complete, Cargo-version-matched Android TLS companion and its certificate-revocation network policy.
- [x] Defer authenticated-cipher AAD until biometric success; handle provider/callback errors and discard authentication results after backgrounding.
- [x] Show per-vault biometric enabled/disabled status on home, Settings, and unlock screens, with matching setup controls and an unavailable unlock action disabled.
- [x] List/download existing cloud vaults and check their encrypted identity before accepting them.
- [x] Synchronize unlocked changes with optimistic concurrency; preserve both sides on conflicts.
- [x] Retry safely after offline operation or uncertain upload acknowledgement.
- [x] Provide conflict review/recovery without silently overwriting either copy.
- [x] Google CSV import uses the existing preview and conflict policies; document reviewing other password managers for unique items.

## Distribution

- [x] Provide debug/release APK build paths, with release signing keys supplied by whoever builds the app.
- [x] No production signing keys, vaults, or device tokens are committed.
- [x] Document ADB installation/update, same-key upgrades, signing-key backup, and Android verification constraints.
- [x] Host Rust tests and the Android compile/package check run in CI.
- [ ] Install and upgrade a release-signed build on a physical phone, preserving the encrypted local vault (debug upgrades have been exercised).

## Extended mobile management

- [x] Native Tools & recovery menu for history, trash/restore/purge, full typed-item editing, advanced search and audits.
- [x] Configurable password/passphrase generation and local strength assessment, including standalone use while locked.
- [x] TOTP/HOTP setup/removal and explicit counter-consuming HOTP generation; Duo enrollment and reviewed push decisions reuse shared validation.
- [x] Byte-based complete encrypted backups and independent-identity restore; CSV/JSON transfers with preview and conflict choices.
- [x] Original-credential-gated data-key replacement; it disables biometric enrollment and queues a sync.
- [x] Vault renaming, list sorting, bulk favorite/unfavorite, multi-line secret editing, Duo passcode type choice, and importing passwords into a new vault.
- [x] Import approvals bind file digest, local revision and policy, and expire when locked or consumed.
- [x] Document destinations are selected before generating export contents; picker return reauthenticates before unlocked exports.
- [x] Original-credential-gated credential changes/deletion; rekey preserves a local encrypted recovery copy and disables biometric enrollment through the UI.
- [x] The rekey recovery copy is a complete vault still wrapped for the **old** password or
  key file (with the same data key, so anyone who opens it can also read later snapshots until
  the data key is replaced with Vault credentials → "Replace encryption key" or `pm storage rotate-key`). After the first original-credential unlock with the new credentials, the app offers
  once to delete it, warning that anyone with the old credentials can open it; Vault
  credentials → "Delete recovery copies" remains available. It also deletes the
  `recovery-local-`/`recovery-cloud-`/`recovery-credentials-` copies sync and conflict
  resolution keep for this vault (attributed by the vault ID in their file name), which keep their
  side's password or key file usable the same way. Every sync and sync-status reply carries the
  notice listing the copies that open with credentials the vault no longer uses. The app shows it
  as a dialog until **OK** dismisses it (`dismiss_credential_notice`). Copies made by earlier
  builds are not attributed to a vault and are left alone. With sync, the server also keeps (by
  default) two earlier snapshots per vault; ones uploaded before the change stay encrypted with
  the old credentials until newer uploads replace them, or an administrator removes them.
- [x] Deleting a local vault also removes its `<vault>.sync.json` checkpoint (server URL and
  vault ID).
- [x] Settings persist in app-private storage; auto-lock, clipboard, history and generator use configured values. Trash age-based purging requires an explicit action.
- [x] Per-vault sync status/check, enable/disable, and comparison downloads; comparison and rekey-recovery copies require explicit sync enabling.
- [ ] Complete the per-feature hardware and desktop round-trip acceptance in the matrix below.

## Later interoperability work (not implemented by the initial Android adapter)

- [x] Desktop browser passkey creation/sign-in integration and its security tests (Chromium end-to-end test registers, signs in, and verifies the signature; Firefox acceptance pending).
- [ ] Android Credential Exchange import/export for direct Google and other provider transfers.
- [ ] External passkey import formats, including supported Bitwarden/FIDO CXF key representations.
- [ ] PRF/largeBlob extensions, related-origin requests, and cross-device QR authentication.
- [x] Mobile payment-card and identity autofill (explicit choice per fill; shared Rust field rules). Device acceptance with real checkout and address forms is still pending.

## Mobile feature parity roadmap

Source comparison: `crates/pm-service/src/cli.rs`, `crates/pm-desktop/src/gui/model.rs`, `crates/pm-desktop/src/gui/workflows/`,
`crates/pm-desktop/src/gui/generator.rs`, `crates/pm-core/src/vault/mobile.rs`, and Android `MainActivity.kt`.
The matrix consolidates the implementation/acceptance distinction for each
capability; preserving data alone does not complete a native workflow.

| Capability | Android implementation | Acceptance still required |
| --- | --- | --- |
| Basic logins | Create/edit, reveal/copy, notes, search, delete | Complete Chrome sign-in/save and Google MFA flows |
| All eight item types | Native create/edit for logins, notes, cards, identities, Wi-Fi, licenses, SSH keys and API secrets | Physical editing/desktop round trips across representative types |
| Rich metadata | Multiple websites and ordinary/secret custom-field editing | Stale draft rejection, preservation of unrelated fields, background clearing |
| Generation and strength | Standalone configurable generator, passphrases, defaults and local assessment | Native screen checks; user preferences and clipboard expiry |
| Search | Live vault search/type chips; advanced text/name/username/site/notes and type/health filters, sorting | Filter results agree with desktop for the same synthetic vault |
| TOTP setup | Set/change/remove Base32/otpauth authenticators; show/copy and site autofill | Complete real-browser MFA and setup cancellation |
| HOTP | Explicit, confirmed next-code action persists the counter; automatic filling never advances it | Device persistence and offline/conflicting counter changes |
| Duo | Enrollment, HOTP/TOTP mode, pending-request review, explicit approve/deny and Verified Push input | Real provider enrollment/push tests with a dedicated test account |
| History | List password revisions and restore a selected revision | Device restore and desktop compatibility |
| Deleted items | Browse, restore, confirmed purge, explicit application of retention settings | Device restore/purge and conflicting-name behavior |
| Vault health | Weak/reused/duplicate/stale/missing-authenticator reports and opt-in online breach checks | Offline/partial network reporting and screen acceptance |
| Complete backups | Dedicated password/key-protected backup containers and independent-identity restore; encrypted snapshot transfer | Physical document I/O and restart recovery; desktop compatibility |
| Portable migration | CSV/JSON preview and policies, file/revision-bound approval, explicit plaintext export | Real system picker, cancelled/changed imports and format-loss review |
| Vault credentials | External-key generation/save/create, original-credential-gated rekey/deletion, encrypted pre-rekey recovery copy | Interrupted rekey, original-key recovery, biometric invalidation, two-device rekey recovery |
| Sync | Connect/list/download/sync/conflict review plus status/check, enable/disable and disabled comparison downloads | Full two-device/offline acceptance and credential-rotation recovery |
| Preferences | Grouped readable summaries and validated explanatory dialogs for generator defaults, auto-lock, clipboard expiry, history and explicitly applied trash retention | Persistence across restart; scoped autofill grant remains at most five minutes |
| Passkeys | Android 14+ provider; private fields protected from ordinary editing | Real relying-party provider use on Android 14+; passkey storage tests on older Android versions do not exercise the provider |

These native workflows expose shared Rust operations through the mobile API. Reuse existing validation, encryption, history, import,
audit, and conflict policies. Android file operations must use the system picker
and bounded byte/stream interfaces rather than assume desktop filesystem paths.
Do not run the CLI or desktop daemon inside the phone app.

For each capability, track implementation, shared/mobile tests, and phone
acceptance separately. Completion requires a native UI, an accessible error and
cancellation path, synthetic success/failure tests, correct lock/background
behavior, and a desktop-to-phone-to-desktop round trip that preserves unrelated
fields, authenticators, passkeys, history, and trash. Destructive/rekey/import
workflows also need interrupted-operation and recovery tests. Do not mark the
whole mobile app accepted merely because an APK builds or a shared Rust test passes.

## Later iPhone phase (not part of the Android release)

- [ ] Swift interface and generated/native bridge to the same Rust mobile API.
- [ ] Keychain biometric key protection with Face ID/Touch ID enrollment invalidation.
- [ ] Password AutoFill credential provider extension, including passkeys.
- [ ] App/extension sharing, locking and encrypted sync verified on hardware.
- [ ] Self-signed installation and provisioning renewal instructions; no App Store publication.

## Remaining device acceptance sequence

1. Install a release-signed APK, then upgrade it with the same key;
   confirm the encrypted vault and biometric enrollment remain usable.
2. Download a synthetic synced vault, unlock by password and by external key,
   enable biometrics, kill/reopen the app, and unlock again without the key file.
3. Cancel/fail biometric prompts; enroll another fingerprint and confirm fallback
   to the original credential. Change the vault password elsewhere and confirm
   stale biometric material is rejected. Disable biometric unlock and retest.
4. Fill and save a test login in Chrome, including separate username/password
   pages and same/cross-origin frames. HTTP, ambiguous origins, and untrusted
   browser signers must never receive a credential. Test another supported browser.
5. Register/sign in with a passkey at an HTTPS relying party using a test account.
   Verify explicit consent, excluded credentials, no matching credential, request
   cancellation, process restart, and offline use of an existing passkey.
6. Exercise native app password binding and native passkey Digital Asset Links;
   verify an unrelated app/certificate cannot request another app's credentials.
7. Edit on two devices offline, reconnect, review conflicting fields, and verify
   both encrypted recovery copies. Confirm synced passkeys work on another Android
   device with the same vault, without copying an unencrypted private key.
8. Background management while viewing a secret, during an unlock, and during sync.
   Return before the configured leave-lock delay expires and verify the session/draft is
   retained; leave beyond it and verify the UI clears and authentication is required.
   Repeat with a zero-second delay, screen-off, and an incomplete Autofill handoff to
   check immediate locking. Verify stale authentication callbacks stay invalid and check
   the configured idle timeout (five minutes by default).
9. Export/import an encrypted vault, restore its passkeys/history/trash, and check
   that screenshots, Android backups, and device transfer cannot capture app data.
10. With a synthetic multi-step login, check the locked **Unlock** suggestion,
    automatic fingerprint prompt and cancellation fallback, compact account sheet,
    then direct account suggestions on the password and TOTP steps without another
    unlock. Check a keyboard with inline support and one using dropdown fallback,
    overflow via **More accounts**, visible custom ports, and stale/removed account
    recovery. Screen-off, another site, and an expired grant must require unlock.
