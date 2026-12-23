//! Password-strength scores kept beside transaction storage, so an audit or a
//! weak-password list after an unlock does not rescore unchanged passwords
//! (docs/storage-log.md, *Strength scores*).
//!
//! A score is derived data: it is keyed by a keyed fingerprint of the exact
//! password it was computed for, never by item, so no edit, restore, merge or
//! applied cloud change can attach it to a different password. It is not part
//! of any item, revision, digest, size or sync state, and it is only ever
//! written as AEAD objects under a subkey of the data key.
use super::*;
use crate::encryption::open_storage;
use std::path::PathBuf;

/// The estimator whose scores the file holds. Change it with any zxcvbn
/// update that may score a password differently: chunks sealed for another
/// estimator fail to authenticate, so their scores are ignored and recomputed.
pub(super) const ESTIMATOR: u16 = 1;
/// The zxcvbn release [`ESTIMATOR`] names, checked against `Cargo.lock`.
#[cfg(test)]
pub(super) const ESTIMATOR_RELEASE: &str = "3.1.2";
const MAGIC: &[u8; 8] = b"PMSCORE1";
/// `MAGIC` and the storage epoch the file is sealed for.
const HEADER: usize = MAGIC.len() + 16;
const FINGERPRINT_KEY: &str = "password-manager 2026-12 vault v3 strength fingerprint v1";
/// A keyed fingerprint and the score byte.
const ENTRY: usize = FINGERPRINT + 1;
const FINGERPRINT: usize = 16;
/// A chunk's length prefix, nonce and tag.
const CHUNK_OVERHEAD: usize = 4 + 24 + 16;
/// A larger file is ignored; no write makes one.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Rewrites are skipped while the file holds at most this many entries more
/// than the vault has scored passwords.
const SLACK: usize = 256;

pub(in crate::vault) type Fingerprint = [u8; FINGERPRINT];
type Entry = (Fingerprint, zxcvbn::Score);

/// The size limit reads and writes share ([`MAX_FILE`]; smaller in tests).
fn max_file() -> u64 {
    #[cfg(test)]
    if let Some(limit) = MAX_FILE_FOR_TEST.get() {
        return limit;
    }
    MAX_FILE
}
/// The most entries a file of one chunk holds within [`max_file`].
fn capacity() -> usize {
    (max_file() as usize).saturating_sub(HEADER + CHUNK_OVERHEAD) / ENTRY
}

/// What a file keeps of `entries` when not all fit: the [`capacity`]
/// smallest fingerprints. Deterministic, so a vault with more distinct
/// passwords than that keeps the same subset across unlocks, and a batch
/// whose new scores all fall outside it writes nothing.
fn select(entries: impl Iterator<Item = Entry>) -> Vec<Entry> {
    let mut entries: Vec<_> = entries.collect();
    entries.sort_unstable_by_key(|(fingerprint, _)| *fingerprint);
    entries.dedup_by_key(|(fingerprint, _)| *fingerprint);
    entries.truncate(capacity());
    entries
}

/// The strength-score file of one layout, under the session's subkey for the
/// layout's storage epoch. A new epoch (a rotated data key) makes every older
/// chunk fail to open, so the file is rewritten for the new key, and the
/// rotation's collection removes it ([`StrengthFile::of_epoch`]).
///
/// The file is `PMSCORE1` and the epoch, followed by chunks, each a
/// big-endian `u32` length and one sealed object whose plaintext is a run of
/// 17-byte entries (fingerprint, score). Reading stops at the first chunk that
/// does not authenticate (a torn append, another estimator or epoch); the next
/// batch then rewrites the file. A score above 4 is treated as absent.
///
/// Only an audit or a weak-password list writes it, off the vault queue and
/// through the session's [`ScoreGuard`](persistence::ScoreGuard).
pub(in crate::vault) struct StrengthFile {
    path: PathBuf,
    seal: Zeroizing<[u8; 32]>,
    fingerprint: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
    epoch: [u8; 16],
    guard: persistence::ScoreGuard,
}

/// What the file holds: its scores, how many entries, and whether a chunk
/// may be appended (every chunk read authenticated).
#[derive(Default)]
struct Known {
    scores: HashMap<Fingerprint, zxcvbn::Score>,
    entries: usize,
    appendable: bool,
}

/// What a batch keeps.
enum Keep {
    /// New scores, as one more chunk.
    Append(Vec<Entry>),
    /// Exactly these scores, replacing the file.
    Replace(Vec<Entry>),
}

impl StrengthFile {
    pub(in crate::vault) fn new(
        path: PathBuf,
        key: Zeroizing<[u8; 32]>,
        context: &[u8],
        epoch: [u8; 16],
        guard: persistence::ScoreGuard,
    ) -> Self {
        let fingerprint = Zeroizing::new(blake3::derive_key(FINGERPRINT_KEY, &key[..]));
        let mut aad = Vec::with_capacity(12 + context.len());
        aad.extend_from_slice(b"PMSCORE\0");
        aad.extend_from_slice(&ESTIMATOR.to_be_bytes());
        aad.extend_from_slice(context);
        Self {
            path,
            seal: key,
            fingerprint,
            aad,
            epoch,
            guard,
        }
    }

    /// Whether the file at `path` starts as one written for `epoch` does.
    pub(in crate::vault) fn of_epoch(path: &Path, epoch: &[u8; 16]) -> bool {
        let mut header = [0; HEADER];
        fs::File::open(path)
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut header))
            .is_ok_and(|()| header[..MAGIC.len()] == *MAGIC && header[MAGIC.len()..] == *epoch)
    }

    pub(in crate::vault) fn fingerprint(&self, password: &SecretString) -> Fingerprint {
        let hash = blake3::keyed_hash(&self.fingerprint, password.expose().as_bytes());
        let mut fingerprint = [0; FINGERPRINT];
        fingerprint.copy_from_slice(&hash.as_bytes()[..FINGERPRINT]);
        fingerprint
    }

    fn read(&self) -> Known {
        let Ok(bytes) = run_blocking_io(|| crate::file::read_bounded_file(&self.path, max_file()))
        else {
            return Known::default();
        };
        let Some(mut rest) = bytes
            .strip_prefix(MAGIC.as_slice())
            .and_then(|rest| rest.strip_prefix(self.epoch.as_slice()))
        else {
            return Known::default();
        };
        let mut known = Known {
            appendable: true,
            ..Known::default()
        };
        while !rest.is_empty() {
            let chunk = rest
                .split_first_chunk::<4>()
                .and_then(|(len, tail)| tail.split_at_checked(u32::from_be_bytes(*len) as usize))
                .and_then(|(sealed, tail)| {
                    let plain = open_storage(&self.seal, &self.aad, sealed)?;
                    (plain.len() % ENTRY == 0).then_some((plain, tail))
                });
            let Some((plain, tail)) = chunk else {
                known.appendable = false;
                break;
            };
            for entry in plain.as_chunks::<ENTRY>().0 {
                let (fingerprint, score) = entry.split_at(FINGERPRINT);
                known.entries += 1;
                if let Ok(score) = zxcvbn::Score::try_from(score[0]) {
                    let fingerprint = fingerprint.try_into().expect("fingerprint width");
                    known.scores.insert(fingerprint, score);
                }
            }
            rest = tail;
        }
        known
    }

    fn chunk(&self, entries: &[Entry]) -> Option<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(entries.len() * ENTRY));
        for (fingerprint, score) in entries {
            plain.extend_from_slice(fingerprint);
            plain.push(u8::from(*score));
        }
        let sealed = crate::encryption::seal_storage(&self.seal, &self.aad, &plain).ok()?;
        let mut chunk = Vec::with_capacity(4 + sealed.len());
        chunk.extend_from_slice(&u32::try_from(sealed.len()).ok()?.to_be_bytes());
        chunk.extend_from_slice(&sealed);
        Some(chunk)
    }

    /// Append one chunk to the existing file, unless the file would then
    /// pass the size limit (`Ok(false)`). Unsynchronized: a lost or torn
    /// append only costs a rescore.
    fn append(&self, entries: &[Entry]) -> std::io::Result<bool> {
        let chunk = self
            .chunk(entries)
            .ok_or_else(|| std::io::Error::other("seal strength scores"))?;
        let mut file = fs::OpenOptions::new().append(true).open(&self.path)?;
        if file.metadata()?.len() + chunk.len() as u64 > max_file() {
            return Ok(false);
        }
        file.write_all(&chunk)?;
        Ok(true)
    }

    /// Replace the file with [`select`]`(entries)`. Never creates the
    /// storage directory.
    fn rewrite(&self, entries: &[Entry]) -> bool {
        let Some(chunk) = self.chunk(&select(entries.iter().copied())) else {
            return false;
        };
        let mut bytes = Vec::with_capacity(HEADER + chunk.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.epoch);
        bytes.extend_from_slice(&chunk);
        let Some(parent) = self.path.parent() else {
            return false;
        };
        tempfile::NamedTempFile::new_in(parent)
            .and_then(|mut file| {
                crate::file::set_private_perms(file.path())?;
                file.write_all(&bytes)?;
                file.persist(&self.path).map_err(|e| e.error)
            })
            .is_ok()
    }

    /// Keep a batch's scores, if the session's guard still allows it.
    /// `known` is what the file held: an append that would pass the size
    /// limit rewrites the file with [`select`] of both, and writes nothing if
    /// that keeps exactly the scores the file holds.
    fn keep(&self, keep: Keep, known: HashMap<Fingerprint, zxcvbn::Score>) -> bool {
        #[cfg(test)]
        if let Some(hook) = BEFORE_WRITE.take() {
            hook();
        }
        self.guard.write(|| match keep {
            Keep::Replace(entries) => self.rewrite(&entries),
            Keep::Append(fresh) => match self.append(&fresh) {
                Ok(true) => true,
                Ok(false) => {
                    let all = select(
                        known
                            .iter()
                            .map(|(fingerprint, score)| (*fingerprint, *score))
                            .chain(fresh),
                    );
                    if all
                        .iter()
                        .all(|(fingerprint, _)| known.contains_key(fingerprint))
                    {
                        return true;
                    }
                    self.rewrite(&all)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.rewrite(&fresh),
                Err(_) => false,
            },
        })
    }

    /// Fill the `cold` caches: from the file where it knows the password,
    /// by scoring the rest (see [`audit::score_passwords`]), then keep what was
    /// scored in one write. With `live`, the batch is an audit that scored
    /// every audited password, and `live` names every other item's password
    /// (any kind, trash included) with its score if one is cached: the file
    /// may then be rewritten to drop scores of passwords no longer in the
    /// vault. Returns how many passwords were scored.
    pub(in crate::vault) fn fill(
        &self,
        cold: &[(&SecretString, &CachedStrength)],
        cancelled: impl Fn() -> bool,
        live: Option<&[(Fingerprint, Option<zxcvbn::Score>)]>,
    ) -> Result<usize, &'static str> {
        let known = self.read();
        let fingerprints: Vec<Fingerprint> = cold
            .iter()
            .map(|(password, _)| self.fingerprint(password))
            .collect();
        let mut misses = Vec::new();
        for (index, (fingerprint, (_, cache))) in fingerprints.iter().zip(cold).enumerate() {
            match known.scores.get(fingerprint) {
                Some(score) => {
                    let _ = cache.0.set(*score);
                }
                None => misses.push(index),
            }
        }
        let unscored: Vec<_> = misses.iter().map(|&index| cold[index]).collect();
        audit::score_passwords(&unscored, &cancelled)?;
        let mut fresh: Vec<_> = misses
            .iter()
            .filter_map(|&index| Some((fingerprints[index], *cold[index].1.0.get()?)))
            .collect();
        fresh.sort_unstable_by_key(|(fingerprint, _)| *fingerprint);
        fresh.dedup_by_key(|(fingerprint, _)| *fingerprint);
        let scored = fresh.len();
        let keep = if let Some(others) = live {
            let mut live: HashMap<Fingerprint, zxcvbn::Score> = fingerprints
                .iter()
                .zip(cold)
                .filter_map(|(fingerprint, (_, cache))| Some((*fingerprint, *cache.0.get()?)))
                .collect();
            for (fingerprint, score) in others {
                if let Some(score) = score.or_else(|| known.scores.get(fingerprint).copied()) {
                    live.entry(*fingerprint).or_insert(score);
                }
            }
            // Without room for the new scores, dead ones must go: they would
            // otherwise keep their places in a full file (see [`select`]).
            let crowded = || {
                !fresh.is_empty()
                    && known.entries + fresh.len() > capacity()
                    && known.scores.keys().any(|known| !live.contains_key(known))
            };
            (!known.appendable || known.entries + fresh.len() > 2 * live.len() + SLACK || crowded())
                .then(|| Keep::Replace(live.into_iter().collect()))
        } else if !known.appendable {
            let mut all = known.scores.clone();
            all.extend(fresh.iter().copied());
            Some(Keep::Replace(all.into_iter().collect()))
        } else {
            None
        };
        match keep {
            Some(keep) => {
                self.keep(keep, known.scores);
            }
            None if !fresh.is_empty() => {
                self.keep(Keep::Append(fresh), known.scores);
            }
            None => {}
        }
        Ok(scored)
    }
}

#[cfg(test)]
thread_local! {
    /// Runs once on this thread right before the next score write.
    pub(in crate::vault) static BEFORE_WRITE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// A smaller size limit for this thread's score files.
    static MAX_FILE_FOR_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[path = "strength_tests.rs"]
mod tests;

#[cfg(test)]
impl StrengthFile {
    /// The same file as sealed for another estimator.
    pub(in crate::vault) fn for_estimator(&self, estimator: u16) -> Self {
        let mut aad = self.aad.clone();
        aad[8..10].copy_from_slice(&estimator.to_be_bytes());
        Self {
            path: self.path.clone(),
            seal: self.seal.clone(),
            fingerprint: self.fingerprint.clone(),
            aad,
            epoch: self.epoch,
            guard: self.guard.clone(),
        }
    }
    pub(in crate::vault) fn path(&self) -> &Path {
        &self.path
    }
    /// The scores the file holds for `passwords`, in order.
    pub(in crate::vault) fn lookup(&self, passwords: &[&str]) -> Vec<Option<u8>> {
        let known = self.read();
        passwords
            .iter()
            .map(|password| {
                known
                    .scores
                    .get(&self.fingerprint(&SecretString::from(*password)))
                    .map(|score| u8::from(*score))
            })
            .collect()
    }
    /// Entries in the file and whether it may be appended to.
    pub(in crate::vault) fn entries(&self) -> (usize, bool) {
        let known = self.read();
        (known.entries, known.appendable)
    }
    /// A sealed chunk of raw entries, as a broken or future writer might leave.
    pub(in crate::vault) fn append_raw(&self, password: &str, score: u8) -> bool {
        let mut plain = self.fingerprint(&SecretString::from(password)).to_vec();
        plain.push(score);
        let sealed = crate::encryption::seal_storage(&self.seal, &self.aad, &plain).unwrap();
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .unwrap();
        file.write_all(&(sealed.len() as u32).to_be_bytes())
            .and_then(|()| file.write_all(&sealed))
            .is_ok()
    }
}
