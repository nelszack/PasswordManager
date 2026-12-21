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

/// The prefix of the apply path's copy (`engine`): made before the apply, so
/// one with this vault's current credentials is from an apply that never
/// committed and preserves nothing.
pub(super) const APPLY_PREFIX: &str = KINDS[2].0;

/// The name prefix of vault `id`'s (hex) copies of the kind `prefix` names.
pub(super) fn copy_prefix(prefix: &str, id: &str) -> String {
    format!("{prefix}{id}-")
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
/// session's (an unreadable one counts as different). An apply-path copy
/// with the session's own credentials is a leftover of an apply that did not
/// commit or of a crash before it: it is removed quietly, best effort, and
/// removed again on a later call if a crash undoes that. Resolution copies
/// with the same credentials keep data and stay, unannounced. Runs under the
/// vault owner, so no apply is between installing its copy and committing.
fn announced(directory: &Path, vault: &Vault, credentials: &VaultCredentials) -> Vec<String> {
    let current = key_block(credentials).map(|block| block.digest());
    let Ok(names) = crate::vault::sync_recovery_copies(directory, vault) else {
        return vec![];
    };
    names
        .into_iter()
        .filter(|name| {
            if current.is_none() || header_key(&directory.join(name)) != current {
                return true;
            }
            if name.starts_with(APPLY_PREFIX) {
                let _ = crate::vault::delete_recovery_copy(directory, name);
            }
            false
        })
        .collect()
}

/// The copies the person dismissed the notice for; an unreadable list is
/// empty, so losing it only shows the notice again.
fn dismissed(vault: &Path) -> Vec<String> {
    read_bounded_file(&dismissed_path(vault), 64 * 1024)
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
    if list.is_empty() {
        match std::fs::remove_file(dismissed_path(&path)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.to_string());
            }
            _ => {}
        }
    } else {
        let bytes = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
        write_private(&dismissed_path(&path), &bytes, true)?;
    }
    Ok(added)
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
