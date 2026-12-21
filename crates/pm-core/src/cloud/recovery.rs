//! The credential notice: which of the recovery copies sync keeps for a vault
//! open with a password or key file the vault no longer uses. It is computed
//! from the copies themselves on every reply that reports it, so no reply,
//! crash or lost connection can lose it, and it stays until the person
//! dismisses it or deletes the copies.
use super::{dismissed_path, read_bounded_file, write_private};
use crate::encryption::{ENCRYPTED_FILE_OVERHEAD, file_key_block, key_block};
use crate::vault::{Vault, VaultCredentials, VaultSession};
use std::{io::Read, path::Path};

/// The kind of copy each prefix names, in the notice.
const KINDS: [(&str, &str); 3] = [
    (
        "recovery-local-",
        "this device's vault before a conflict resolution",
    ),
    (
        "recovery-cloud-",
        "the cloud's vault before a conflict resolution",
    ),
    (
        "recovery-credentials-",
        "this device's vault before a sync applied another device's password or key file",
    ),
];
const _: () = assert!(KINDS.len() == crate::vault::SYNC_RECOVERY_PREFIXES.len());

/// The prefix of the apply path's copy (`engine`), made before the apply.
pub(super) const APPLY_PREFIX: &str = KINDS[2].0;

/// The name prefix of vault `id`'s (hex) copies of the kind `prefix` names.
pub(super) fn copy_prefix(prefix: &str, id: &str) -> String {
    format!("{prefix}{id}-")
}

/// How many copies of one vault state the apply path keeps at most.
const APPLY_COPIES: u8 = 4;

/// Keeps `snapshot`, vault `id`'s (hex) encrypted sync snapshot, as the apply
/// path's recovery copy before an apply replaces this device's credentials,
/// and returns the copy's name.
///
/// Candidate names are derived from the snapshot (its payload and its key
/// block) and a small counter, so a retry of an apply that failed, with the
/// vault unchanged, finds the copy an earlier attempt made instead of adding
/// another full one every time. An existing copy is relied on only while it
/// is still exactly that snapshot ([`still_kept`]); one that was unlocked,
/// edited, rekeyed, damaged or partly deleted since is left alone, and the
/// next name gets a new copy. Nothing is ever overwritten or deleted here.
/// When every name is taken by such a copy, the apply is refused.
///
/// No lock covers the copy: an unconverted copy has no storage, so no
/// writer lock, until something unlocks it. The check runs under the
/// vault's owner directly before the apply, which keeps the window short.
pub(super) fn keep_credentials(
    directory: &Path,
    server_url: &str,
    id: &str,
    snapshot: &[u8],
) -> Result<String, String> {
    for candidate in 0..APPLY_COPIES {
        let mut hasher = blake3::Hasher::new_derive_key(
            "password-manager 2026-12 recovery copy of an applied vault v2",
        );
        let suffix = hasher.update(&[candidate]).update(snapshot).finalize();
        let name = format!(
            "{}{}.enc",
            copy_prefix(APPLY_PREFIX, id),
            hex::encode(&suffix.as_bytes()[..16])
        );
        let path = directory.join(&name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if still_kept(&path, &metadata, snapshot) => return Ok(name),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                super::install_copy(&path, server_url, id, None, snapshot, true)?;
                return Ok(name);
            }
            Err(error) => return Err(format!("could not check recovery copy {name}: {error}")),
        }
    }
    Err(format!(
        "This vault could not be kept in a recovery copy before applying another device's \
         password or key file: its {APPLY_COPIES} earlier copies were changed since. Delete \
         recovery copies, then sync again"
    ))
}

/// Whether the copy at `path` still is exactly `snapshot`, so it opens with
/// this vault's current password or key file and holds all of this state: a
/// regular file with the same bytes (so the same header, key block and
/// authenticated payload), its sync checkpoint, and no transaction storage
/// (unlocking converts a copy, and a deletion that stopped part-way may have
/// left the file without its checkpoint). Anything else is not relied on.
fn still_kept(path: &Path, metadata: &std::fs::Metadata, snapshot: &[u8]) -> bool {
    let storage = path.with_file_name(format!(
        "{}.storage",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    metadata.is_file()
        && metadata.len() == snapshot.len() as u64
        && matches!(super::binding(path), Ok(Some(_)))
        && matches!(std::fs::symlink_metadata(storage), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        && same_contents(path, snapshot)
}

/// Whether the file at `path` holds exactly `snapshot`, compared in chunks
/// so a large vault is never held in memory twice.
fn same_contents(path: &Path, snapshot: &[u8]) -> bool {
    const CHUNK: usize = 64 * 1024;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == snapshot.len() as u64)
    {
        return false;
    }
    let mut chunk = vec![0; CHUNK];
    let mut compared = 0;
    loop {
        let read = match file.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        if read == 0 {
            // End of file, exactly at the snapshot's end.
            return compared == snapshot.len();
        }
        match snapshot.get(compared..compared + read) {
            Some(expected) if *expected == chunk[..read] => compared += read,
            // Different bytes, or more of them than the snapshot has.
            _ => return false,
        }
    }
}

/// The key block digest in a copy's header, read without decrypting it. It
/// is unauthenticated: it only decides what the notice lists.
fn header_key(path: &Path) -> Option<[u8; 32]> {
    let mut header = Vec::with_capacity(ENCRYPTED_FILE_OVERHEAD);
    std::fs::File::open(path)
        .ok()?
        .take(ENCRYPTED_FILE_OVERHEAD as u64)
        .read_to_end(&mut header)
        .ok()?;
    file_key_block(&header).map(|block| block.digest())
}

/// The copies to announce, sorted: those whose key block differs from the
/// session's (an unreadable one counts as different). Every other copy stays,
/// unannounced, and is never removed automatically: matching credentials do
/// not make a copy redundant (the person can unlock and edit it, even from
/// another session at the same moment). It stays listed among the recovery
/// copies until the person deletes them.
fn announced(directory: &Path, vault: &Vault, credentials: &VaultCredentials) -> Vec<String> {
    let current = key_block(credentials).map(|block| block.digest());
    let Ok(names) = crate::vault::sync_recovery_copies(directory, vault) else {
        return vec![];
    };
    names
        .into_iter()
        .filter(|name| current.is_none() || header_key(&directory.join(name)) != current)
        .collect()
}

/// The largest dismissal list, read and written alike.
const DISMISSED_LIMIT: usize = 1024 * 1024;

/// The copies the person dismissed the notice for; an unreadable list is
/// empty, so losing it only shows the notice again.
fn dismissed(vault: &Path) -> Vec<String> {
    read_bounded_file(&dismissed_path(vault), DISMISSED_LIMIT as u64)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// The notice for the open vault, if any copy is announced and not dismissed.
pub(crate) fn notice(
    directory: &Path,
    vault: &Vault,
    credentials: &VaultCredentials,
) -> Option<String> {
    let dismissed = vault
        .sync_path()
        .map(|path| dismissed(&path))
        .unwrap_or_default();
    let lines: Vec<String> = announced(directory, vault, credentials)
        .into_iter()
        .filter(|name| !dismissed.contains(name))
        .map(|name| {
            let kind = KINDS
                .iter()
                .find(|(prefix, _)| name.starts_with(prefix))
                .map_or("", |(_, kind)| kind);
            format!("- {name} ({kind})")
        })
        .collect();
    if lines.is_empty() {
        return None;
    }
    Some(format!(
        "Recovery copies of this vault open with a password or key file it no longer uses:\n\
         {}\n\
         Anyone who knows that password or key file can open them. If a sync changed this \
         vault's password or key file, unlock with the new one from now on. Delete the copies \
         under Recovery copies once you no longer need them, or dismiss this notice to keep them.",
        lines.join("\n")
    ))
}

/// The copies a notice names.
fn named_in(notice: &str) -> impl Iterator<Item = &str> {
    notice.lines().filter_map(|line| {
        line.strip_prefix("- ")
            .and_then(|line| line.split_once(" ("))
            .map(|(name, _)| name)
    })
}

/// Dismisses the notice for the announced copies that `shown` (a notice the
/// person saw) names, or for all of them, and returns how many. A copy
/// announced later is not covered. The list forgets copies that are gone.
pub(crate) fn dismiss(
    directory: &Path,
    vault: &Vault,
    credentials: &VaultCredentials,
    shown: Option<&str>,
) -> Result<usize, String> {
    let path = vault.sync_path()?;
    let existing = crate::vault::sync_recovery_copies(directory, vault)?;
    let mut list: Vec<String> = dismissed(&path)
        .into_iter()
        .filter(|name| existing.contains(name))
        .collect();
    let before = list.len();
    for name in announced(directory, vault, credentials) {
        if !list.contains(&name) && shown.is_none_or(|shown| named_in(shown).any(|n| n == name)) {
            list.push(name);
        }
    }
    let added = list.len() - before;
    save_dismissed(&path, &list)?;
    Ok(added)
}

/// Saves the dismissal list of the vault at `vault`, refusing one that
/// [`dismissed`] could not read back. The list names only copies that still
/// exist (about 90 bytes each, so over ten thousand fit); one that does not
/// fit fails, rather than being reported as dismissed and then read as empty.
fn save_dismissed(vault: &Path, list: &[String]) -> Result<(), String> {
    let path = dismissed_path(vault);
    if list.is_empty() {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
            _ => Ok(()),
        };
    }
    let bytes = serde_json::to_vec(list).map_err(|e| e.to_string())?;
    if bytes.len() > DISMISSED_LIMIT {
        return Err(
            "Too many recovery copies to dismiss the notice for; delete recovery copies instead"
                .into(),
        );
    }
    write_private(&path, &bytes, true)
}

/// The credential notice for the unlocked vault of `session`, whose copies
/// are in `directory`.
pub fn recovery_notice(directory: &Path, session: &VaultSession) -> Option<String> {
    notice(directory, session.vault()?, session.credentials()?)
}

/// Dismisses the credential notice of `session`'s vault: for the copies
/// `shown` names, or for all announced ones. Returns how many.
pub fn dismiss_recovery_notice(
    directory: &Path,
    session: &VaultSession,
    shown: Option<&str>,
) -> Result<usize, String> {
    let (Some(vault), Some(credentials)) = (session.vault(), session.credentials()) else {
        return Err("Unlock a vault first".into());
    };
    dismiss(directory, vault, credentials, shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dismissal list is saved only if it reads back: one at the limit
    /// round-trips, one byte more is refused and leaves the saved list.
    #[test]
    fn a_dismissal_list_is_saved_only_if_it_reads_back() {
        let directory = tempfile::tempdir().unwrap();
        let vault = directory.path().join("vault.snapshot");
        // `["…"]`: four bytes around the name.
        let at_limit = vec!["x".repeat(DISMISSED_LIMIT - 4)];
        save_dismissed(&vault, &at_limit).unwrap();
        assert_eq!(dismissed(&vault), at_limit);
        let over = vec!["y".repeat(DISMISSED_LIMIT - 3)];
        let error = save_dismissed(&vault, &over).unwrap_err();
        assert!(error.contains("Too many"), "{error}");
        assert_eq!(dismissed(&vault), at_limit, "the earlier list stays");
        save_dismissed(&vault, &[]).unwrap();
        assert!(!dismissed_path(&vault).exists());
    }

    /// A copy is compared with the snapshot in chunks: only the same bytes
    /// and the same length match.
    #[test]
    fn a_copy_matches_only_the_same_bytes_compared_in_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let copy = directory.path().join("copy.enc");
        // Several chunks and a partial last one.
        let snapshot: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let matches = |bytes: &[u8]| {
            std::fs::write(&copy, bytes).unwrap();
            same_contents(&copy, &snapshot)
        };
        assert!(matches(&snapshot), "equal");
        let mut later = snapshot.clone();
        later[150_000] ^= 1;
        assert!(!matches(&later), "one byte differs in a later chunk");
        let mut last = snapshot.clone();
        *last.last_mut().unwrap() ^= 1;
        assert!(!matches(&last), "the last byte differs");
        assert!(!matches(&snapshot[..snapshot.len() - 1]), "shorter");
        let mut longer = snapshot.clone();
        longer.push(0);
        assert!(!matches(&longer), "longer");
        assert!(!matches(&[]), "empty");
        std::fs::remove_file(&copy).unwrap();
        assert!(!same_contents(&copy, &snapshot), "missing");
        std::fs::create_dir(&copy).unwrap();
        assert!(!same_contents(&copy, &snapshot), "not a file");
    }
}
