# Use cloud sync from the terminal

Install the server and issue a token per device using the
[administration guide](cloud-sync-admin.md). Client-side SSH setup and remote
updates are not part of the application.

These commands configure the desktop/CLI client. For the phone's native settings
and credential handling, see [Connect a device](cloud-sync.md#connect-a-device).

## Connect and enable a local vault

```bash
pm sync connect https://sync.example.com --token-file ./device-token
pm start
pm unlock
pm sync enable
```

Replace the URL and token path with those supplied for your server. Omit
`--token-file` for a hidden token prompt. Connection validation happens before
replacing saved credentials. Unlock each additional local vault and run
`pm sync enable` to synchronize it.

## Connect another device and download

Issue a separate credential for the new device, then run:

```bash
pm sync connect https://sync.example.com --token-file ./new-device-token
pm sync vaults
pm sync pull
pm unlock
```

Use the vault's existing password or external key. A single cloud vault is
selected automatically; otherwise choose a vault or pass its ID to `pull`.
Use `pm sync pull ID --copy` for a separate comparison copy with sync disabled.

## Check or pause sync

```bash
pm sync status
pm sync check
pm sync now
pm sync disable
```

Disabling sync retains local and remote copies. While the local service runs,
it synchronizes sync-enabled vaults in the background. `pm config
--sync-automatic false` turns that off for every vault (the desktop's **Automatically
synchronize enabled vaults** setting); `pm sync now` still works. Server installation, device
revocation, updates, and recovery are covered in the administration guide.

## Resolve concurrent edits

Run `pm sync conflicts` to obtain a review token and redacted field comparisons.
Use `pm sync resolve --review TOKEN --choose ID:FIELD:local --choose ID:OTHER:remote`,
with one choice for every reported field. Both full encrypted versions are saved
as local recovery vaults with sync disabled before the result is applied and
uploaded. A changed local or cloud snapshot invalidates the review. See
[conflict recovery](cloud-sync-admin.md#conflicts-and-password-changes) for grouped
fields, absent items, password changes, and offline recovery.

Recovery vaults keep the password or key file they were saved under usable,
possibly an earlier one, until they are deleted. `pm sync recovery-copies` lists
the open vault's recovery copies on this machine, with the credential notice
when some open with a password or key file the vault no longer uses. Every sync
shows that notice until `pm sync recovery-copies --dismiss` dismisses it, and
`pm sync recovery-copies --delete` removes the copies after confirmation (`--yes`
skips it).
