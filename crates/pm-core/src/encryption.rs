//! Vault encryption, format 3 (docs/storage-log.md, "Keys").
//!
//! Every vault has one random 256-bit **data key**. A credential (master
//! password or key file) only derives a **key-encryption key** that wraps the
//! data key in a small *key block*; every object on disk and in the cloud is
//! encrypted under a purpose-specific subkey of the data key. Changing the
//! credential rewraps the data key (a tiny header write); rotating the data
//! key is a separate, explicit operation that rewrites everything.
//!
//! Untrusted headers name a KDF *profile* from a short allowlist instead of
//! raw Argon2 parameters, so no file can make a client allocate more than the
//! largest supported profile, and every Argon2 run goes through the
//! process-wide budget in [`crate::kdf`].
use crate::file::{key_file_path, new_key_file_path, read_bounded_file, sync_parent};
use crate::secret::SecretBuffer;
use crate::types::PasswordType;
use crate::vault::{VaultCredentials, VaultError};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInOut, Generate, KeyInit, Payload},
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
};
use zeroize::{Zeroize, Zeroizing};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;
const VAULT_MAGIC: &[u8; 8] = b"PMVAULT\0";
/// Encrypted file format. Formats 1 and 2 (a key derived directly from the
/// credential) are no longer read; see [`LEGACY_FORMAT`].
const FORMAT_VERSION: u8 = 3;
/// A portable snapshot: backups, exports, cloud transfers, picked files, and
/// a vault downloaded or restored but not yet opened.
pub(crate) const KIND_SNAPSHOT: u8 = 1;
/// The commit point of a vault's local transaction storage.
pub(crate) const KIND_MANIFEST: u8 = 2;
/// `profile ‖ generation ‖ salt ‖ wrap nonce ‖ wrapped data key ‖ wrap tag`.
pub(crate) const KEY_BLOCK_LEN: usize =
    1 + GENERATION_LEN + SALT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;
/// The credential generation: a big-endian `u64`, at least 1.
const GENERATION_LEN: usize = 8;
const SALT_AT: usize = 1 + GENERATION_LEN;
const NONCE_AT: usize = SALT_AT + SALT_LEN;
const WRAPPED_AT: usize = NONCE_AT + NONCE_LEN;
/// `magic ‖ format ‖ kind ‖ key block ‖ nonce`; all of it is associated data.
const HEADER_LEN: usize = 8 + 1 + 1 + KEY_BLOCK_LEN + NONCE_LEN;
pub(crate) const ENCRYPTED_FILE_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Size padding (docs/sync-deltas.md, "Padding"). Records that leave the
/// device (portable snapshots and cloud deltas) are padded inside their AEAD
/// so their length reveals only a size class: everything up to `floor`
/// looks the same, and above it each power of two is split into four equal
/// steps (at most 25% overhead, about 12% on average). The plaintext ends in
/// `0x80` followed by zeros; unpadding strips the zeros and requires the
/// marker, so the padding is authenticated and unambiguous.
pub(crate) const SNAPSHOT_PAD_FLOOR: usize = 64 * 1024;
pub(crate) const DELTA_PAD_FLOOR: usize = 1024;
const PAD_MARKER: u8 = 0x80;

/// The padded length of a record of `len` bytes, never above `cap` unless
/// `len` already is.
pub(crate) fn padded_len(len: usize, floor: usize, cap: usize) -> usize {
    let target = if len <= floor {
        floor
    } else {
        let step = 1usize << (usize::BITS - 1 - len.leading_zeros()).saturating_sub(2);
        len.div_ceil(step).saturating_mul(step)
    };
    target.min(cap).max(len)
}

/// Appends the marker and zeros so the record that `buffer` becomes, with
/// `outside` more bytes around it (header, nonce, tag), is padded.
pub(crate) fn pad(buffer: &mut SecretBuffer, outside: usize, floor: usize) {
    const ZEROS: [u8; 4096] = [0; 4096];
    let unpadded = buffer.len() + 1 + outside;
    let target = padded_len(
        unpadded,
        floor,
        pm_contracts::vault::MAX_VAULT_BYTES as usize,
    );
    buffer.reserve(target - unpadded + 1 + TAG_LEN);
    buffer.extend_from_slice(&[PAD_MARKER]);
    let mut remaining = target - unpadded;
    while remaining > 0 {
        let n = remaining.min(ZEROS.len());
        buffer.extend_from_slice(&ZEROS[..n]);
        remaining -= n;
    }
}

/// The length of the payload of authenticated padded plaintext, or `None`
/// if the padding is malformed.
pub(crate) fn unpadded_len(plaintext: &[u8]) -> Option<usize> {
    let marker = plaintext.iter().rposition(|&byte| byte != 0)?;
    (plaintext[marker] == PAD_MARKER).then_some(marker)
}

/// Shown for files written by releases before format 3.
pub(crate) const LEGACY_FORMAT: &str = "this vault file uses an encrypted format from an earlier \
release that this version no longer opens; export it as portable JSON with that release (`pm \
export`) and import the export into a new vault (see docs/storage-log.md, \"Vaults from earlier \
releases\")";
/// Shown for a header from a newer release.
const NEWER_FORMAT: &str = "unsupported encrypted vault format from a newer release; update this \
application";
/// Shown when a storage manifest is offered where a portable file is needed.
pub(crate) const MANIFEST_NOT_PORTABLE: &str = "this file is the manifest of a vault's local \
storage, not a portable vault; export an encrypted vault snapshot or an encrypted backup and \
use that file instead";

/// Domain-separated subkeys of the data key. Every label is versioned and
/// used for exactly one purpose; `context` binds the object's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// Payload of a portable snapshot.
    Snapshot,
    /// Payload of a storage manifest.
    Manifest,
    /// Storage checkpoints, transaction frames, the snapshot-cache record and
    /// the password-strength scores (context: vault ID ‖ storage epoch).
    StorageCheckpoint,
    StorageTransaction,
    StorageSnapshotCache,
    StorageStrength,
    /// Cloud delta records (context: vault ID).
    SyncDelta,
    /// The local sync base (context: vault ID ‖ key-block digest), so a
    /// credential change makes the next upload a full snapshot that carries
    /// the new key block.
    SyncBase,
    /// This device's passkey PIN record (context: vault ID).
    PasskeyPin,
    /// Attachment blobs (context: vault ID): the AEAD key of every blob.
    AttachmentBlob,
    /// Attachment blob IDs (context: vault ID): the BLAKE3 key that names a
    /// blob after its content, so equal content dedups and the name reveals
    /// nothing without the data key.
    AttachmentBlobId,
    /// Reserved for the sync write key (`sync-write v1`) that a later sync
    /// protocol revision lets the server check without reading data.
    #[allow(dead_code)]
    SyncWrite,
}
impl Purpose {
    const fn label(self) -> &'static str {
        match self {
            Self::Snapshot => "password-manager 2026-12 vault v3 snapshot v1",
            Self::Manifest => "password-manager 2026-12 vault v3 storage manifest v1",
            Self::StorageCheckpoint => "password-manager 2026-12 vault v3 storage checkpoint v1",
            Self::StorageTransaction => "password-manager 2026-12 vault v3 storage transaction v1",
            Self::StorageSnapshotCache => {
                "password-manager 2026-12 vault v3 storage snapshot cache v1"
            }
            Self::StorageStrength => "password-manager 2026-12 vault v3 storage strength v1",
            Self::SyncDelta => "password-manager 2026-12 vault v3 sync delta v1",
            Self::SyncBase => "password-manager 2026-12 vault v3 sync base v1",
            Self::PasskeyPin => "password-manager 2026-12 vault v3 passkey pin v1",
            Self::AttachmentBlob => "password-manager 2026-12 vault v3 attachment blob v1",
            Self::AttachmentBlobId => "password-manager 2026-12 vault v3 attachment blob id v1",
            Self::SyncWrite => "password-manager 2026-12 vault v3 sync-write v1",
        }
    }
    #[cfg(test)]
    pub(crate) const ALL: [Self; 12] = [
        Self::Snapshot,
        Self::Manifest,
        Self::StorageCheckpoint,
        Self::StorageTransaction,
        Self::StorageSnapshotCache,
        Self::StorageStrength,
        Self::SyncDelta,
        Self::SyncBase,
        Self::PasskeyPin,
        Self::AttachmentBlob,
        Self::AttachmentBlobId,
        Self::SyncWrite,
    ];
}
const KEY_WRAP_AAD: &[u8] = b"password-manager 2026-12 vault v3 key wrap\0";
const KEY_FILE_KEK: &str = "password-manager 2026-12 vault v3 key-file kek v1";

/// The supported ways to derive a key-encryption key. A header names one by
/// its byte; any other byte is refused before anything is allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KdfProfile {
    /// BLAKE3 of a key file's contents (no Argon2).
    KeyFile,
    /// Argon2id, 64 MiB, 3 passes, 4 lanes: every platform, including phones.
    /// Four lanes (RFC 9106's recommendation) fill four cores: the same cost
    /// per guess for an attacker in about 40% less unlock time.
    Argon2idV1,
    /// A cheap profile for unit tests only; production builds refuse it.
    #[cfg(test)]
    Test,
}
impl KdfProfile {
    fn id(self) -> u8 {
        match self {
            Self::KeyFile => 0,
            Self::Argon2idV1 => 1,
            #[cfg(test)]
            Self::Test => 0xf0,
        }
    }
    fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::KeyFile),
            1 => Some(Self::Argon2idV1),
            #[cfg(test)]
            0xf0 => Some(Self::Test),
            _ => None,
        }
    }
    /// Argon2id memory (KiB), passes and lanes; `None` for key files.
    pub(crate) fn argon2(self) -> Option<(u32, u32, u32)> {
        match self {
            Self::KeyFile => None,
            Self::Argon2idV1 => Some((64 * 1024, 3, 4)),
            #[cfg(test)]
            Self::Test => Some((8 * 1024, 1, 1)),
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PROFILE: std::cell::Cell<KdfProfile> = const { std::cell::Cell::new(KdfProfile::Test) };
    /// Argon2 working-memory allocations on this thread, for tests that
    /// prove a header is refused before any allocation.
    pub(crate) static ARGON2_ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The profile new password key blocks use.
fn password_profile() -> KdfProfile {
    #[cfg(test)]
    {
        TEST_PROFILE.get()
    }
    #[cfg(not(test))]
    {
        KdfProfile::Argon2idV1
    }
}

/// Run `operation` with new password key blocks using `profile`.
#[cfg(test)]
pub(crate) fn with_test_kdf_profile<T>(profile: KdfProfile, operation: impl FnOnce() -> T) -> T {
    struct Restore(KdfProfile);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_PROFILE.set(self.0);
        }
    }
    let _restore = Restore(TEST_PROFILE.replace(profile));
    operation()
}

/// Why encrypted bytes could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptError {
    /// A wrong password or key file, or modified contents.
    WrongKey,
    /// Too many key derivations are already running in this process.
    Busy,
    /// The header is malformed, from another format, or names no supported profile.
    Invalid(&'static str),
}
impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongKey => f.write_str("incorrect password/key or modified encrypted contents"),
            Self::Busy => f.write_str(crate::kdf::BUSY),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}
impl From<DecryptError> for VaultError {
    fn from(error: DecryptError) -> Self {
        match error {
            DecryptError::WrongKey => Self::WrongKey,
            DecryptError::Busy => Self::Busy,
            DecryptError::Invalid(message) => Self::Validation(message.into()),
        }
    }
}
impl From<DecryptError> for String {
    fn from(error: DecryptError) -> Self {
        error.to_string()
    }
}

/// The public, authenticated record of how this vault's data key is wrapped:
/// the KDF profile, the credential generation, salt, and the AEAD-wrapped
/// data key. It is the same in the local manifest and in every portable
/// snapshot of the vault, so a downloaded snapshot opens with the same
/// password.
///
/// The **credential generation** orders credential changes: a new vault
/// starts at 1, and every rewrap or data-key rotation takes the next one. It
/// is part of the wrap's associated data, so only a holder of the credential
/// that opens the block can have written it ([`KeyChoice`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyBlock([u8; KEY_BLOCK_LEN]);
impl std::fmt::Debug for KeyBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KeyBlock({:?}, generation {})",
            self.profile(),
            self.generation()
        )
    }
}
impl KeyBlock {
    fn parse(bytes: &[u8]) -> Result<Self, DecryptError> {
        let bytes: [u8; KEY_BLOCK_LEN] = bytes
            .try_into()
            .map_err(|_| DecryptError::Invalid("invalid vault key block"))?;
        KdfProfile::from_id(bytes[0])
            .ok_or(DecryptError::Invalid("unsupported vault KDF profile"))?;
        let block = Self(bytes);
        if block.generation() == 0 {
            return Err(DecryptError::Invalid("invalid vault key block"));
        }
        Ok(block)
    }
    pub(crate) fn profile(&self) -> KdfProfile {
        KdfProfile::from_id(self.0[0]).expect("validated when parsed or built")
    }
    /// The credential generation (see [`KeyBlock`]). Authenticated by the
    /// wrap, so it can be trusted once this block opened, and otherwise only
    /// names the block (as its digest does).
    pub(crate) fn generation(&self) -> u64 {
        u64::from_be_bytes(
            self.0[1..SALT_AT]
                .try_into()
                .expect("a fixed-size generation"),
        )
    }
    fn salt(&self) -> &[u8] {
        &self.0[SALT_AT..NONCE_AT]
    }
    fn wrap_aad(profile: u8, generation: &[u8], salt: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(KEY_WRAP_AAD.len() + 2 + GENERATION_LEN + SALT_LEN);
        aad.extend_from_slice(KEY_WRAP_AAD);
        aad.push(FORMAT_VERSION);
        aad.push(profile);
        aad.extend_from_slice(generation);
        aad.extend_from_slice(salt);
        aad
    }
    /// Wrap `data_key` under `kek`, which was derived for `profile` and
    /// `salt`, as credential `generation`.
    fn wrap(
        profile: KdfProfile,
        generation: u64,
        salt: [u8; SALT_LEN],
        kek: &[u8; KEY_LEN],
        data_key: &[u8; KEY_LEN],
    ) -> Result<Self, String> {
        let mut block = [0u8; KEY_BLOCK_LEN];
        block[0] = profile.id();
        block[1..SALT_AT].copy_from_slice(&generation.to_be_bytes());
        block[SALT_AT..NONCE_AT].copy_from_slice(&salt);
        let nonce = XNonce::generate();
        block[NONCE_AT..WRAPPED_AT].copy_from_slice(&nonce);
        let aad = Self::wrap_aad(profile.id(), &block[1..SALT_AT], &salt);
        let body = &mut block[WRAPPED_AT..KEY_BLOCK_LEN - TAG_LEN];
        body.copy_from_slice(data_key);
        let tag = XChaCha20Poly1305::new(kek.into())
            .encrypt_inout_detached(&nonce, &aad, body.into())
            .map_err(|_| "key wrapping failed".to_string())?;
        block[KEY_BLOCK_LEN - TAG_LEN..].copy_from_slice(&tag);
        Ok(Self(block))
    }
    /// The data key, if `kek` is this block's key-encryption key.
    fn unwrap_key(&self, kek: &[u8; KEY_LEN]) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        let nonce = XNonce::try_from(&self.0[NONCE_AT..WRAPPED_AT]).ok()?;
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(kek.into())
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &self.0[WRAPPED_AT..],
                        aad: &Self::wrap_aad(self.0[0], &self.0[1..SALT_AT], self.salt()),
                    },
                )
                .ok()?,
        );
        Some(Zeroizing::new(plain[..].try_into().ok()?))
    }
    /// A public digest naming exactly this wrapping.
    pub(crate) fn digest(&self) -> [u8; 32] {
        *blake3::hash(&self.0).as_bytes()
    }
    /// A synthetic block for fixtures whose wrapped key opens with no credential.
    #[cfg(any(test, feature = "fixtures", feature = "fuzzing"))]
    fn synthetic(password: bool, seed: u8) -> Self {
        let mut block = [seed; KEY_BLOCK_LEN];
        block[0] = if password {
            KdfProfile::Argon2idV1.id()
        } else {
            KdfProfile::KeyFile.id()
        };
        block[1..SALT_AT].copy_from_slice(&1u64.to_be_bytes());
        Self(block)
    }
}

/// Which key block a vault keeps when its copy (`local`) meets another copy
/// of the same vault (`cloud`), both wrapping the same data key. Credentials
/// cannot be merged, so exactly one wins, and every device decides the same
/// way from the two blocks alone:
///
/// - the higher credential generation wins, so a replayed or withheld older
///   credential (a lower generation) is never adopted;
/// - at the same generation two devices changed credentials concurrently,
///   and the block with the lexicographically larger digest wins, so both
///   devices converge instead of alternating. The losing credentials must be
///   kept in a recovery copy and the person told (`concurrent`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyChoice {
    /// Both copies carry the same key block.
    Same,
    /// Keep the local key block.
    Local { concurrent: bool },
    /// Adopt the cloud copy's key block.
    Cloud { concurrent: bool },
}
impl KeyChoice {
    pub(crate) fn between(local: &KeyBlock, cloud: &KeyBlock) -> Self {
        use std::cmp::Ordering;
        match local.generation().cmp(&cloud.generation()) {
            Ordering::Greater => Self::Local { concurrent: false },
            Ordering::Less => Self::Cloud { concurrent: false },
            Ordering::Equal => match local.digest().cmp(&cloud.digest()) {
                Ordering::Equal => Self::Same,
                Ordering::Greater => Self::Local { concurrent: true },
                Ordering::Less => Self::Cloud { concurrent: true },
            },
        }
    }
    /// Whether the cloud copy's key block is the one to use.
    pub(crate) fn takes_cloud(self) -> bool {
        matches!(self, Self::Cloud { .. })
    }
}

/// The parsed, untrusted header of an encrypted file. Parsing never runs a KDF.
struct Header<'a> {
    kind: u8,
    key_block: KeyBlock,
    nonce: XNonce,
    /// The complete header, authenticated as associated data.
    bytes: &'a [u8],
    ciphertext: &'a [u8],
}
impl<'a> Header<'a> {
    fn parse(encrypted: &'a [u8]) -> Result<Self, DecryptError> {
        if !encrypted.starts_with(VAULT_MAGIC) || encrypted.len() < 9 {
            return Err(DecryptError::Invalid(
                "invalid or truncated encrypted vault header",
            ));
        }
        match encrypted[8] {
            FORMAT_VERSION => {}
            version if version > FORMAT_VERSION => return Err(DecryptError::Invalid(NEWER_FORMAT)),
            _ => return Err(DecryptError::Invalid(LEGACY_FORMAT)),
        }
        if encrypted.len() < ENCRYPTED_FILE_OVERHEAD {
            return Err(DecryptError::Invalid(
                "invalid or truncated encrypted vault header",
            ));
        }
        let kind = encrypted[9];
        if !matches!(kind, KIND_SNAPSHOT | KIND_MANIFEST) {
            return Err(DecryptError::Invalid("unsupported encrypted vault kind"));
        }
        let key_block = KeyBlock::parse(&encrypted[10..10 + KEY_BLOCK_LEN])?;
        let (bytes, ciphertext) = encrypted.split_at(HEADER_LEN);
        Ok(Self {
            kind,
            key_block,
            nonce: XNonce::try_from(&bytes[10 + KEY_BLOCK_LEN..])
                .map_err(|_| DecryptError::Invalid("invalid vault nonce"))?,
            bytes,
            ciphertext,
        })
    }
}

/// Shared policy for new vault credentials, including desktop form feedback.
pub fn validate_new_password(password: &str) -> Result<(), &'static str> {
    check_new_password(password, || zxcvbn::zxcvbn(password, &[]).score())
}

/// [`validate_new_password`] with a strength score the caller may already
/// have, so live feedback scores each keystroke once. `score` runs only for
/// passwords long enough to need it.
pub fn check_new_password(
    password: &str,
    score: impl FnOnce() -> zxcvbn::Score,
) -> Result<(), &'static str> {
    if password.chars().count() < 14 {
        return Err("master passwords must contain at least 14 characters");
    }
    if score() <= zxcvbn::Score::Two {
        return Err(
            "master password is too predictable; use a unique generated password or passphrase",
        );
    }
    Ok(())
}

fn generate_key(path: &std::path::Path) -> Result<[u8; 32], String> {
    let key = Zeroizing::new(<[u8; 32]>::generate());
    let mut file = create_key_file(path)
        .map_err(|e| format!("could not create key file {}: {e}", path.display()))?;
    let result = protect_key_file(&file, path)
        .map_err(|e| format!("could not protect key file {}: {e}", path.display()))
        .and_then(|_| {
            file.write_all(&*key)
                .map_err(|e| format!("could not write key file {}: {e}", path.display()))
                .and_then(|_| {
                    file.sync_all()
                        .map_err(|e| format!("could not sync key file {}: {e}", path.display()))
                })
                .and_then(|_| {
                    sync_parent(path).map_err(|e| {
                        format!("could not sync key directory {}: {e}", path.display())
                    })
                })
        });
    // Windows writers deny delete sharing as well as read/write sharing.
    // Close before cleaning up an unsuccessful creation.
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(*key)
}

fn create_key_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Deny data access until the private ACL is installed and the writer
        // closes. Changing ACLs needs WRITE_DAC, not shared data access.
        options.share_mode(0);
    }
    options.open(path)
}

fn protect_key_file(file: &std::fs::File, _path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        crate::file::set_private_perms(_path)
    }
}

/// Argon2id into owned, wiped memory, admitted by the process-wide budget.
fn argon2id(
    password: &[u8],
    salt: &[u8],
    (memory_kib, iterations, parallelism): (u32, u32, u32),
) -> Result<Zeroizing<[u8; 32]>, DecryptError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|_| DecryptError::Invalid("unsupported vault KDF profile"))?;
    run_cpu_intensive(|| {
        crate::kdf::run(memory_kib, || {
            #[cfg(test)]
            ARGON2_ALLOCATIONS.set(ARGON2_ALLOCATIONS.get() + 1);
            // Argon2's allocating API frees its working memory without wiping
            // it. Own the blocks so password-derived state is erased on every
            // return path.
            let mut memory = Zeroizing::new(Vec::new());
            memory
                .try_reserve_exact(params.block_count())
                .map_err(|_| DecryptError::Busy)?;
            memory.resize(params.block_count(), Block::default());
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut key = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into_with_memory(password, salt, &mut *key, &mut *memory)
                .map_err(|_| DecryptError::Invalid("invalid vault salt"))?;
            Ok(key)
        })
        .map_err(|_| DecryptError::Busy)?
    })
}

fn run_cpu_intensive<T>(operation: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(operation)
    } else {
        operation()
    }
}

fn master_key_from_keyfile(keyfile_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(keyfile_bytes).as_bytes()
}
/// The digest of the key file at `key` (resolved under the data directory).
/// With `new`, a fresh random key file is created there first.
pub fn try_keyfile_master_key(key: &str, new: bool) -> Result<[u8; 32], String> {
    if new {
        let file_path = new_key_file_path(key)?;
        let bytes = Zeroizing::new(generate_key(&file_path)?);
        Ok(master_key_from_keyfile(&*bytes))
    } else {
        let file_path = key_file_path(key)?;
        let bytes = read_bounded_file(&file_path, MAX_KEY_FILE_BYTES)
            .map_err(|e| format!("could not read key file {}: {e}", file_path.display()))?;
        Ok(master_key_from_keyfile(&bytes))
    }
}

fn keyfile_kek(master: &[u8; 32], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new([0u8; 32 + SALT_LEN]);
    material[..32].copy_from_slice(master);
    material[32..].copy_from_slice(salt);
    Zeroizing::new(blake3::derive_key(KEY_FILE_KEK, &*material))
}

/// Credentials from key-file contents supplied by a host (the mobile document
/// picker); no filesystem path is resolved.
pub(crate) fn keyfile_bytes_credentials(bytes: &[u8]) -> Result<VaultCredentials, String> {
    if bytes.is_empty() || bytes.len() > MAX_KEY_FILE_BYTES as usize {
        return Err("Invalid key file size".into());
    }
    Ok(VaultCredentials::KeyFile(Zeroizing::new(
        master_key_from_keyfile(bytes),
    )))
}

/// The key-encryption key `credentials` derive for `block`, or why not.
/// Never runs a KDF for a profile the credential cannot open.
fn kek_for(
    credentials: &VaultCredentials,
    profile: KdfProfile,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DecryptError> {
    match (credentials, profile.argon2()) {
        (VaultCredentials::Unlock(PasswordType::Password(password)), Some(parameters)) => {
            argon2id(password.as_bytes(), salt, parameters)
        }
        (VaultCredentials::Unlock(PasswordType::Key(path)), None) => {
            let master = Zeroizing::new(
                try_keyfile_master_key(path, false).map_err(|_| DecryptError::WrongKey)?,
            );
            Ok(keyfile_kek(&master, salt))
        }
        (VaultCredentials::KeyFile(master), None) => Ok(keyfile_kek(master, salt)),
        _ => Err(DecryptError::WrongKey),
    }
}

/// Session credentials for `block`: the cached data key when `credentials`
/// already hold it, otherwise the key `credentials` unwrap from `block`.
fn session_for(
    credentials: &VaultCredentials,
    block: &KeyBlock,
) -> Result<VaultCredentials, DecryptError> {
    if let VaultCredentials::Session { data_key, .. } = credentials {
        return Ok(VaultCredentials::Session {
            data_key: *data_key,
            key_block: *block,
        });
    }
    let kek = kek_for(credentials, block.profile(), block.salt())?;
    let data_key = block.unwrap_key(&kek).ok_or(DecryptError::WrongKey)?;
    Ok(VaultCredentials::Session {
        data_key: *data_key,
        key_block: *block,
    })
}

/// A key block wrapping `data_key` under supplied `credentials` as credential
/// `generation`, with a fresh salt.
fn new_key_block(
    credentials: &VaultCredentials,
    data_key: &[u8; KEY_LEN],
    generation: u64,
) -> Result<KeyBlock, VaultError> {
    let profile = match credentials {
        VaultCredentials::Unlock(PasswordType::Password(_)) => password_profile(),
        VaultCredentials::Unlock(PasswordType::Key(_)) | VaultCredentials::KeyFile(_) => {
            KdfProfile::KeyFile
        }
        _ => return Err("an unlock credential is required".into()),
    };
    let salt = <[u8; SALT_LEN]>::generate();
    let kek = kek_for(credentials, profile, &salt).map_err(|error| match error {
        DecryptError::WrongKey => "could not read the key file".into(),
        other => VaultError::from(other),
    })?;
    Ok(KeyBlock::wrap(profile, generation, salt, &kek, data_key)?)
}

/// The credential generation after `current`'s: a credential change always
/// orders after every key block this session holds or adopted.
fn next_generation(current: &KeyBlock) -> Result<u64, VaultError> {
    current
        .generation()
        .checked_add(1)
        .ok_or_else(|| "the vault's credential generation is exhausted".into())
}

/// Turn supplied credentials into a session with a **new random data key**
/// (a new vault or backup) at credential generation 1. Cached sessions are
/// unchanged.
pub(crate) fn ensure_session(credentials: &mut VaultCredentials) -> Result<(), VaultError> {
    if credentials.cached() {
        return Ok(());
    }
    let data_key = Zeroizing::new(<[u8; KEY_LEN]>::generate());
    let key_block = new_key_block(credentials, &data_key, 1)?;
    *credentials = VaultCredentials::Session {
        data_key: *data_key,
        key_block,
    };
    Ok(())
}

/// Credential change: the same data key wrapped under `replacement` (a
/// password or key file) with a fresh salt, at the next credential
/// generation. Nothing encrypted under the data key changes, so storage,
/// sync anchors and passkey PINs stay valid.
pub(crate) fn rewrap(
    current: &VaultCredentials,
    replacement: &VaultCredentials,
) -> Result<VaultCredentials, VaultError> {
    let VaultCredentials::Session {
        data_key,
        key_block,
    } = current
    else {
        return Err("an unlocked session is required".into());
    };
    let key_block = new_key_block(replacement, data_key, next_generation(key_block)?)?;
    Ok(VaultCredentials::Session {
        data_key: *data_key,
        key_block,
    })
}

/// Data-key rotation: a new random data key wrapped under `credential`,
/// which must open the current session's key block, at the next credential
/// generation. Everything encrypted under the old data key must then be
/// rewritten by the caller.
pub(crate) fn rotate(
    current: &VaultCredentials,
    credential: &VaultCredentials,
) -> Result<VaultCredentials, VaultError> {
    if !unwraps_session(current, credential)? {
        return Err(
            "that password or key file does not open this vault; nothing was changed".into(),
        );
    }
    let VaultCredentials::Session { key_block, .. } = current else {
        return Err("an unlocked session is required".into());
    };
    let data_key = Zeroizing::new(<[u8; KEY_LEN]>::generate());
    let key_block = new_key_block(credential, &data_key, next_generation(key_block)?)?;
    Ok(VaultCredentials::Session {
        data_key: *data_key,
        key_block,
    })
}

/// Session credentials from a data key a host kept (biometric unlock): the
/// file's own key block, so a later commit keeps the same wrapping. The key
/// is checked when the file is decrypted.
pub(crate) fn data_key_session(
    encrypted: &[u8],
    data_key: [u8; KEY_LEN],
) -> Result<VaultCredentials, String> {
    Ok(VaultCredentials::Session {
        data_key,
        key_block: Header::parse(encrypted)?.key_block,
    })
}

/// Whether this unlocked session's data key is wrapped by a master password,
/// so the person can be re-verified with `password_matches`.
pub(crate) fn password_session(credentials: &VaultCredentials) -> bool {
    matches!(credentials, VaultCredentials::Session { key_block, .. } if key_block.profile() != KdfProfile::KeyFile)
}

/// Whether `password` unwraps this unlocked session's data key: re-verifies
/// the person without reading or decrypting the vault. See
/// [`credentials_match`] for the errors.
pub(crate) fn password_matches(
    credentials: &VaultCredentials,
    password: &str,
) -> Result<bool, DecryptError> {
    credentials_match(credentials, &PasswordType::Password(password.into()))
}

/// Whether `key` (the master password, or the key file at a path) unwraps
/// this unlocked session's data key. A password never matches a key-file
/// session, and a key file never matches a password session; a key file that
/// cannot be read does not match either. An error means no credential was
/// checked: the KDF budget was saturated ([`DecryptError::Busy`], retryable)
/// or the key block is unusable. Callers must not count it as a failed
/// attempt.
pub(crate) fn credentials_match(
    credentials: &VaultCredentials,
    key: &PasswordType,
) -> Result<bool, DecryptError> {
    unwraps_session(credentials, &VaultCredentials::Unlock(key.clone()))
}

/// [`credentials_match`] for credentials a host supplied, such as the
/// contents of a picked key file.
fn unwraps_session(
    credentials: &VaultCredentials,
    supplied: &VaultCredentials,
) -> Result<bool, DecryptError> {
    let VaultCredentials::Session {
        data_key,
        key_block,
    } = credentials
    else {
        return Ok(false);
    };
    let kek = match kek_for(supplied, key_block.profile(), key_block.salt()) {
        Ok(kek) => kek,
        Err(DecryptError::WrongKey) => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(key_block.unwrap_key(&kek).is_some_and(|unwrapped| {
        subtle::ConstantTimeEq::ct_eq(&unwrapped[..], &data_key[..]).into()
    }))
}

/// Whether two credentials are the same data key and the same wrapping.
#[cfg(test)]
pub(crate) fn same_session(left: &VaultCredentials, right: &VaultCredentials) -> bool {
    same_data_key(left, right)
        && matches!(
            (left, right),
            (
                VaultCredentials::Session { key_block: a, .. },
                VaultCredentials::Session { key_block: b, .. },
            ) if a == b
        )
}

/// Whether two sessions hold the same data key (possibly wrapped differently).
pub(crate) fn same_data_key(left: &VaultCredentials, right: &VaultCredentials) -> bool {
    match (left, right) {
        (
            VaultCredentials::Session { data_key: a, .. },
            VaultCredentials::Session { data_key: b, .. },
        ) => subtle::ConstantTimeEq::ct_eq(&a[..], &b[..]).into(),
        _ => false,
    }
}

/// A subkey of the session's data key for `purpose`, bound to `context`.
pub(crate) fn subkey(
    credentials: &VaultCredentials,
    purpose: Purpose,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let VaultCredentials::Session { data_key, .. } = credentials else {
        return Err("an unlocked session is required".into());
    };
    Ok(subkey_of(data_key, purpose, context))
}
fn subkey_of(data_key: &[u8; KEY_LEN], purpose: Purpose, context: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(purpose.label());
    hasher.update(data_key);
    hasher.update(context);
    let key = Zeroizing::new(*hasher.finalize().as_bytes());
    hasher.zeroize();
    key
}

/// The key block an encrypted file carries, without running a KDF; `None`
/// for anything that is not a current-format vault file. Unauthenticated
/// until the file is decrypted.
pub(crate) fn file_key_block(encrypted: &[u8]) -> Option<KeyBlock> {
    Header::parse(encrypted).ok().map(|header| header.key_block)
}

/// The key block of an unlocked session.
pub(crate) fn key_block(credentials: &VaultCredentials) -> Option<KeyBlock> {
    match credentials {
        VaultCredentials::Session { key_block, .. } => Some(*key_block),
        _ => None,
    }
}

/// Encrypts a portable snapshot. Errors stay typed: credentials that still
/// need a key derivation fail with [`VaultError::Busy`] while the derivation
/// budget is saturated, which callers report as retryable.
pub fn try_encrypt_file_in_place(
    key_pass: &mut VaultCredentials,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, VaultError> {
    let mut plaintext = Zeroizing::new(plaintext);
    let len = plaintext.len();
    if plaintext.capacity() - len >= snapshot_overhead(len) {
        // Frame within the caller's allocation: no copy or reallocation.
        plaintext.resize(len + HEADER_LEN, 0);
        plaintext.copy_within(..len, HEADER_LEN);
        return encrypt_framed(key_pass, SecretBuffer::from(plaintext), KIND_SNAPSHOT);
    }
    let mut framed = framed_plaintext(len);
    framed.extend_from_slice(&plaintext);
    drop(plaintext);
    encrypt_framed(key_pass, framed, KIND_SNAPSHOT)
}

/// A plaintext buffer with the header reserved in front and room for
/// `payload_capacity` bytes plus the tag, so encryption neither moves nor
/// reallocates the serialized document.
pub(crate) fn framed_plaintext(payload_capacity: usize) -> SecretBuffer {
    let mut framed = SecretBuffer::with_capacity(
        payload_capacity.saturating_add(snapshot_overhead(payload_capacity)),
    );
    framed.extend_from_slice(&[0; HEADER_LEN]);
    framed
}

/// The bytes a portable snapshot adds to a payload of `len` bytes: header,
/// padding and tag.
pub(crate) fn snapshot_overhead(len: usize) -> usize {
    padded_len(
        len.saturating_add(ENCRYPTED_FILE_OVERHEAD + 1),
        SNAPSHOT_PAD_FLOOR,
        pm_contracts::vault::MAX_VAULT_BYTES as usize,
    ) - len
}

/// Encrypt a storage manifest under the session's data key and key block.
pub(crate) fn encrypt_storage_manifest(
    key_pass: &VaultCredentials,
    bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if !key_pass.cached() {
        return Err("an unlocked session is required".into());
    }
    let mut framed = framed_plaintext(bytes.len());
    framed.extend_from_slice(bytes);
    encrypt_framed(&mut key_pass.clone(), framed, KIND_MANIFEST).map_err(|e| e.to_string())
}

/// The header kind of encrypted bytes (not authenticated).
fn kind_of(bytes: &[u8]) -> Option<u8> {
    (bytes.starts_with(VAULT_MAGIC) && bytes.get(8) == Some(&FORMAT_VERSION))
        .then(|| bytes.get(9).copied())
        .flatten()
}
/// Whether `bytes` start like a storage manifest (not authenticated).
pub(crate) fn is_storage_manifest(bytes: &[u8]) -> bool {
    kind_of(bytes) == Some(KIND_MANIFEST)
}

/// Encrypt in place, then fill in the header. Supplied credentials become a
/// session with a new data key.
fn encrypt_framed(
    key_pass: &mut VaultCredentials,
    mut framed: SecretBuffer,
    kind: u8,
) -> Result<Vec<u8>, VaultError> {
    if framed.len() < HEADER_LEN {
        return Err("encryption failure".into());
    }
    ensure_session(key_pass)?;
    let VaultCredentials::Session {
        data_key,
        key_block,
    } = &*key_pass
    else {
        unreachable!("ensure_session leaves a session");
    };
    let purpose = if kind == KIND_MANIFEST {
        Purpose::Manifest
    } else {
        // Portable snapshots leave the device: pad them to a size class.
        pad(&mut framed, TAG_LEN, SNAPSHOT_PAD_FLOOR);
        Purpose::Snapshot
    };
    let cipher = XChaCha20Poly1305::new((&*subkey_of(data_key, purpose, &[])).into());
    let nonce = XNonce::generate();
    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(VAULT_MAGIC);
    header[8] = FORMAT_VERSION;
    header[9] = kind;
    header[10..10 + KEY_BLOCK_LEN].copy_from_slice(&key_block.0);
    header[10 + KEY_BLOCK_LEN..].copy_from_slice(&nonce);
    // Reserve the tag while the buffer still holds plaintext; growth wipes.
    framed.reserve(TAG_LEN);
    let tag = cipher
        .encrypt_inout_detached(&nonce, &header, (&mut framed[HEADER_LEN..]).into())
        .map_err(|_| VaultError::from("encryption failure"))?;
    framed[..HEADER_LEN].copy_from_slice(&header);
    framed.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *framed.into_inner()))
}

/// Inspect untrusted format metadata without running a KDF. Only portable
/// snapshots pass: a storage manifest is never uploadable or transferable.
pub fn validate_vault_header(encrypted: &[u8]) -> Result<(), &'static str> {
    match Header::parse(encrypted) {
        Ok(header) if header.kind == KIND_SNAPSHOT => Ok(()),
        Ok(_) => Err(MANIFEST_NOT_PORTABLE),
        Err(DecryptError::Invalid(message)) => Err(message),
        Err(_) => Err("invalid encrypted vault header"),
    }
}

/// [`validate_vault_header`] for a vault in the host's own storage, which may
/// be a manifest or a portable snapshot not yet opened.
pub(crate) fn validate_stored_vault_header(encrypted: &[u8]) -> Result<(), &'static str> {
    match Header::parse(encrypted) {
        Ok(_) => Ok(()),
        Err(DecryptError::Invalid(message)) => Err(message),
        Err(_) => Err("invalid encrypted vault header"),
    }
}

/// Decrypt a portable snapshot. Supplied credentials become the session (the
/// data key and this file's key block); a session that already holds the data
/// key adopts this file's key block, so a credential change made on another
/// device arrives with its snapshot.
pub fn decrypt_file(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    decrypt_kind(key_pass, encrypted, KIND_SNAPSHOT)
}

/// Decrypt a storage manifest exactly like [`decrypt_file`].
pub(crate) fn decrypt_storage_manifest(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    decrypt_kind(key_pass, encrypted, KIND_MANIFEST)
}

fn decrypt_kind(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
    kind: u8,
) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    let header = Header::parse(encrypted)?;
    if header.kind != kind {
        return Err(DecryptError::Invalid(if kind == KIND_SNAPSHOT {
            MANIFEST_NOT_PORTABLE
        } else {
            "not a vault storage manifest"
        }));
    }
    let session = session_for(key_pass, &header.key_block)?;
    let VaultCredentials::Session { data_key, .. } = &session else {
        unreachable!("session_for returns a session");
    };
    let purpose = if kind == KIND_MANIFEST {
        Purpose::Manifest
    } else {
        Purpose::Snapshot
    };
    let mut plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*subkey_of(data_key, purpose, &[])).into())
            .decrypt(
                &header.nonce,
                Payload {
                    msg: header.ciphertext,
                    aad: header.bytes,
                },
            )
            .map_err(|_| DecryptError::WrongKey)?,
    );
    if kind == KIND_SNAPSHOT {
        let len = unpadded_len(&plaintext)
            .ok_or(DecryptError::Invalid("invalid encrypted vault padding"))?;
        plaintext.truncate(len);
    }
    *key_pass = session;
    Ok(plaintext)
}

/// One independently authenticated storage object: a fresh random 192-bit
/// nonce, ciphertext, and tag. `aad` carries the object's complete identity.
pub(crate) fn seal_storage(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = XNonce::generate();
    let mut sealed = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(plaintext);
    // Capacity is reserved for the tag, so the plaintext is never reallocated.
    match XChaCha20Poly1305::new(key.into()).encrypt_inout_detached(
        &nonce,
        aad,
        (&mut sealed[NONCE_LEN..]).into(),
    ) {
        Ok(tag) => {
            sealed.extend_from_slice(&tag);
            Ok(sealed)
        }
        Err(_) => {
            sealed.zeroize();
            Err("storage encryption failed".into())
        }
    }
}

/// Authenticate and decrypt a [`seal_storage`] object.
pub(crate) fn open_storage(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let nonce = XNonce::try_from(&sealed[..NONCE_LEN]).ok()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &nonce,
            Payload {
                msg: &sealed[NONCE_LEN..],
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

/// [`open_storage`] without a second buffer: authenticates `sealed`, then
/// decrypts its body in place and returns the plaintext slice. The caller owns
/// (and wipes) the buffer; on failure it is left unchanged.
pub(crate) fn open_storage_in_place<'a>(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &'a mut [u8],
) -> Option<&'a [u8]> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, rest) = sealed.split_at_mut(NONCE_LEN);
    let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    let nonce = XNonce::try_from(&nonce[..]).ok()?;
    let tag = chacha20poly1305::Tag::try_from(&tag[..]).ok()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(&nonce, aad, body.into(), &tag)
        .ok()?;
    Some(&sealed[NONCE_LEN..sealed.len() - TAG_LEN])
}

/// Synthetic session credentials for fixtures: data key `[seed; 32]` and a
/// key block no credential opens.
#[cfg(any(test, feature = "fixtures", feature = "fuzzing"))]
pub fn synthetic_session(seed: u8, password: bool) -> VaultCredentials {
    VaultCredentials::Session {
        data_key: [seed; 32],
        key_block: KeyBlock::synthetic(password, seed),
    }
}

#[cfg(test)]
#[path = "encryption_tests.rs"]
mod test;
