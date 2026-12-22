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
const FINGERPRINT_KEY: &str = "password-manager 2026-12 vault v3 strength fingerprint v1";
/// A keyed fingerprint and the score byte.
const ENTRY: usize = FINGERPRINT + 1;
const FINGERPRINT: usize = 16;
/// A larger file is ignored and rewritten.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Rewrites are skipped while the file holds at most this many entries more
/// than the vault has scored passwords.
const SLACK: usize = 256;

type Fingerprint = [u8; FINGERPRINT];

/// The strength-score file of one layout, under the session's subkey for the
/// layout's storage epoch. A new epoch (a rotated data key) makes every older
/// chunk fail to open, so the file is rewritten for the new key.
///
/// The file is `PMSCORE1` followed by chunks, each a big-endian `u32` length
/// and one sealed object whose plaintext is a run of 17-byte entries
/// (fingerprint, score). Reading stops at the first chunk that does not
/// authenticate (a torn append, another estimator or epoch); the next batch
/// then rewrites the file. A score above 4 is treated as absent.
pub(in crate::vault) struct StrengthFile {
    path: PathBuf,
    seal: Zeroizing<[u8; 32]>,
    fingerprint: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
}

/// What the file holds: its scores, how many entries, and whether a chunk
/// may be appended (every chunk read authenticated).
#[derive(Default)]
struct Known {
    scores: HashMap<Fingerprint, zxcvbn::Score>,
    entries: usize,
    appendable: bool,
}

impl StrengthFile {
    pub(in crate::vault) fn new(path: PathBuf, key: Zeroizing<[u8; 32]>, context: &[u8]) -> Self {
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
        }
    }

    fn fingerprint(&self, password: &SecretString) -> Fingerprint {
        let hash = blake3::keyed_hash(&self.fingerprint, password.expose().as_bytes());
        let mut fingerprint = [0; FINGERPRINT];
        fingerprint.copy_from_slice(&hash.as_bytes()[..FINGERPRINT]);
        fingerprint
    }

    fn read(&self) -> Known {
        let Ok(bytes) = run_blocking_io(|| crate::file::read_bounded_file(&self.path, MAX_FILE))
        else {
            return Known::default();
        };
        let Some(mut rest) = bytes.strip_prefix(MAGIC.as_slice()) else {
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

    fn chunk(&self, entries: &[(Fingerprint, zxcvbn::Score)]) -> Option<Vec<u8>> {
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

    /// Append one chunk to an existing file. Unsynchronized: a lost or torn
    /// append only costs a rescore.
    fn append(&self, entries: &[(Fingerprint, zxcvbn::Score)]) -> bool {
        let Some(chunk) = self.chunk(entries) else {
            return false;
        };
        run_blocking_io(|| {
            fs::OpenOptions::new()
                .append(true)
                .open(&self.path)
                .and_then(|mut file| {
                    if file.metadata()?.len() > MAX_FILE {
                        return Err(std::io::Error::other("strength file too large"));
                    }
                    file.write_all(&chunk)
                })
                .is_ok()
        })
    }

    /// Replace the file with exactly `entries`.
    fn rewrite(&self, entries: &[(Fingerprint, zxcvbn::Score)]) -> bool {
        let Some(chunk) = self.chunk(entries) else {
            return false;
        };
        let mut bytes = Vec::with_capacity(MAGIC.len() + chunk.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&chunk);
        run_blocking_io(|| crate::file::write_private(&self.path, &bytes, true).is_ok())
    }

    /// Score one password just written and keep the score, on the scoring
    /// worker so the commit does not wait for zxcvbn (whose cost grows with
    /// the password's length). The item shares `cache`, so a reader that
    /// needs the score meanwhile waits for, or computes, the same value.
    /// Tests score inline unless [`score_on_worker`] was called.
    pub(in crate::vault) fn score_later(self, password: SecretString, cache: CachedStrength) {
        let work = move || {
            let score = *cache
                .0
                .get_or_init(|| zxcvbn::zxcvbn(password.expose(), &[]).score());
            self.record(&password, score);
        };
        #[cfg(test)]
        if INLINE.get() {
            return work();
        }
        worker::submit(Box::new(work));
    }

    /// Keep one score computed at write time.
    pub(in crate::vault) fn record(&self, password: &SecretString, score: zxcvbn::Score) {
        let entry = [(self.fingerprint(password), score)];
        if !self.append(&entry) && !self.path.exists() {
            self.rewrite(&entry);
        }
    }

    /// Fill the `cold` caches: from the file where it knows the password,
    /// by scoring the rest (see [`audit::score_passwords`]), then keep what was
    /// scored in one write. `complete` says the batch holds every password
    /// the file should know (an audit with no score in memory yet), so it may
    /// rewrite the file to drop scores of passwords no longer in the vault.
    /// Returns how many passwords were scored.
    pub(in crate::vault) fn fill(
        &self,
        cold: &[(&SecretString, &CachedStrength)],
        cancelled: impl Fn() -> bool,
        complete: bool,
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
        let rewrite = |entries: Vec<(Fingerprint, zxcvbn::Score)>| self.rewrite(&entries);
        if complete {
            let mut live: Vec<_> = fingerprints
                .iter()
                .zip(cold)
                .filter_map(|(fingerprint, (_, cache))| Some((*fingerprint, *cache.0.get()?)))
                .collect();
            live.sort_unstable_by_key(|(fingerprint, _)| *fingerprint);
            live.dedup_by_key(|(fingerprint, _)| *fingerprint);
            if !known.appendable || known.entries + fresh.len() > 2 * live.len() + SLACK {
                rewrite(live);
                return Ok(fresh.len());
            }
        } else if !known.appendable {
            let mut all: HashMap<_, _> = known.scores;
            all.extend(fresh.iter().copied());
            rewrite(all.into_iter().collect());
            return Ok(fresh.len());
        }
        if !fresh.is_empty() {
            self.append(&fresh);
        }
        Ok(fresh.len())
    }
}

#[cfg(test)]
thread_local! {
    static INLINE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}
/// Score writes on this thread on the worker, as outside tests (benchmarks).
#[cfg(test)]
pub(in crate::vault) fn score_on_worker() {
    INLINE.set(false);
}

/// One long-lived thread for write-time scores, started by the first.
mod worker {
    use std::sync::{Mutex, OnceLock, mpsc};

    type Job = Box<dyn FnOnce() + Send>;

    /// Queue `job`. If the worker cannot run, the score is left for the
    /// next audit, which computes and keeps it.
    pub(super) fn submit(job: Job) {
        static QUEUE: OnceLock<Option<Mutex<mpsc::Sender<Job>>>> = OnceLock::new();
        let queue = QUEUE.get_or_init(|| {
            let (sender, jobs) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("strength-scores".into())
                .spawn(move || jobs.into_iter().for_each(|job| job()))
                .ok()
                .map(|_| Mutex::new(sender))
        });
        if let Some(queue) = queue
            && let Ok(sender) = queue.lock()
        {
            let _ = sender.send(job);
        }
    }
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
