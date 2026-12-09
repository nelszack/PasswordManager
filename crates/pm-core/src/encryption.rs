use crate::file::{key_file_path, new_key_file_path, read_bounded_file, sync_parent};
use crate::secret::SecretBuffer;
use crate::types::PasswordType;
use crate::vault::VaultCredentials;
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
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;
const NONCE_LEN: usize = 24;
const VAULT_MAGIC: &[u8; 8] = b"PMVAULT\0";
const VAULT_VERSION: u8 = 1;
/// Encrypted file version of a transaction-storage manifest (docs/storage-log.md).
/// Older binaries accept only [`VAULT_VERSION`], so they refuse a migrated layout
/// before any document decode.
const STORAGE_MANIFEST_VERSION: u8 = 2;
const STORAGE_MANIFEST_KEY: &str = "password-manager 2026-12 storage manifest v1";
/// Shown by clients that only understand single-file vaults.
pub(crate) const TRANSACTION_STORAGE_UNSUPPORTED: &str = "this vault was migrated to \
transaction storage, which this client does not support; open it with the desktop app or \
CLI, or restore an encrypted backup";
const KDF_KEYFILE: u8 = 0;
const KDF_ARGON2ID: u8 = 1;
const HEADER_LEN: usize = 8 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;
pub(crate) const ENCRYPTED_FILE_OVERHEAD: usize = HEADER_LEN + 16;

#[derive(Clone, Copy)]
pub(crate) struct KdfParameters {
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
}

/// Settings for new vaults and rekeys. Each vault header records its own
/// settings, so vaults created with one lane keep opening unchanged. Four lanes
/// (RFC 9106's recommendation) let `argon2`'s `parallel` feature fill four
/// cores: the same memory and passes, so the same cost per guess for an
/// attacker, in about 40% less unlock time on a multi-core desktop.
pub(crate) const PRODUCTION_KDF_PARAMETERS: KdfParameters = KdfParameters {
    memory_kib: 64 * 1024,
    iterations: 3,
    parallelism: 4,
};

#[cfg(test)]
const FAST_TEST_KDF_PARAMETERS: KdfParameters = KdfParameters {
    memory_kib: 8 * 1024,
    iterations: 1,
    parallelism: 1,
};

#[cfg(test)]
thread_local! {
    static TEST_KDF_PARAMETERS: std::cell::Cell<KdfParameters> =
        const { std::cell::Cell::new(FAST_TEST_KDF_PARAMETERS) };
}

fn active_kdf_parameters() -> KdfParameters {
    #[cfg(test)]
    {
        TEST_KDF_PARAMETERS.get()
    }
    #[cfg(not(test))]
    {
        PRODUCTION_KDF_PARAMETERS
    }
}

#[cfg(test)]
pub(crate) fn with_test_kdf_parameters<T>(
    parameters: KdfParameters,
    operation: impl FnOnce() -> T,
) -> T {
    struct Restore(KdfParameters);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_KDF_PARAMETERS.set(self.0);
        }
    }

    let previous = TEST_KDF_PARAMETERS.replace(parameters);
    let _restore = Restore(previous);
    operation()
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

/// Why a prompt for a new secret produced no value.
#[derive(Debug, PartialEq, Eq)]
pub enum PromptFailure {
    /// The password policy rejected a scripted value (invalid input).
    Rejected(String),
    /// The prompt could not run or read its input.
    Unavailable(String),
}

impl std::fmt::Display for PromptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(message) | Self::Unavailable(message) => f.write_str(message),
        }
    }
}

/// Prompt twice for a new secret. `label` names it ("master password", "PIN").
pub fn try_prompt_for_confirmed_password(
    label: &str,
    require_minimum: bool,
    retry: impl Fn(&str),
) -> Result<String, PromptFailure> {
    let hidden = |prompt: &str, what: &str| {
        crate::prompt::hidden(prompt, what).map_err(PromptFailure::Unavailable)
    };
    let first = if require_minimum {
        format!("New {label} (14+ characters, hard to guess): ")
    } else {
        format!("New {label}: ")
    };
    let second = format!("Re-enter the new {label}: ");
    let (first, second) = (first.as_str(), second.as_str());
    if crate::prompt::from_stdin() {
        // Scripts supply the value once; validation failures cannot be retried.
        // Wrapped at once so a rejected value is wiped too.
        let mut value = Zeroizing::new(hidden(first, label)?);
        if require_minimum {
            validate_new_password(&value)
                .map_err(|error| PromptFailure::Rejected(format!("{error}.")))?;
        }
        return Ok(std::mem::take(&mut *value));
    }
    loop {
        let mut p1 = Zeroizing::new(hidden(first, label)?);
        if require_minimum && let Err(error) = validate_new_password(&p1) {
            // Explain the rule immediately instead of after a second prompt.
            retry(&format!("{error}. Try again."));
            p1.zeroize();
            continue;
        }
        let mut p2 = Zeroizing::new(hidden(second, &format!("{label} confirmation"))?);
        if p1 == p2 {
            p2.zeroize();
            return Ok(std::mem::take(&mut *p1));
        }
        retry("The two entries don't match. Try again.");
        p1.zeroize();
        p2.zeroize();
    }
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

fn master_key_from_password_with_params(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Option<[u8; 32]> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32)).ok()?;
    run_cpu_intensive(|| {
        // Argon2's allocating API frees its working memory without wiping it.
        // Own the blocks so password-derived state is erased on every return path.
        let mut memory = Zeroizing::new(Vec::new());
        memory.try_reserve_exact(params.block_count()).ok()?;
        memory.resize(params.block_count(), Block::default());
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into_with_memory(password.as_bytes(), salt, &mut *key, &mut *memory)
            .ok()?;
        Some(*key)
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

fn master_key_from_password(password: &str, salt: &[u8]) -> [u8; 32] {
    let parameters = active_kdf_parameters();
    master_key_from_password_with_params(
        password,
        salt,
        parameters.memory_kib,
        parameters.iterations,
        parameters.parallelism,
    )
    .expect("the built-in Argon2 parameters are valid")
}
fn master_key_from_keyfile(keyfile_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(keyfile_bytes).as_bytes()
}
/// Master key from the key file at `key` (resolved under the data directory).
/// With `new`, a fresh random key file is created there first. Passwords are
/// derived only with a vault's own random salt; see [`encryption_master`].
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

fn encryption_key_from_master(master_key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("vault-encryption-v1", master_key)
}

/// Mobile adapters supply key-file contents from the system document picker;
/// resolving desktop data paths would be invalid in an application sandbox.
pub(crate) fn credentials_from_keyfile_bytes(
    encrypted: &[u8],
    bytes: &[u8],
) -> Result<VaultCredentials, String> {
    let header = VaultHeader::parse(encrypted)?;
    if header.kdf != KDF_KEYFILE || bytes.is_empty() || bytes.len() > MAX_KEY_FILE_BYTES as usize {
        return Err("This vault does not accept the supplied key file".into());
    }
    let master = Zeroizing::new(master_key_from_keyfile(bytes));
    Ok(header.session(encryption_key_from_master(&master)))
}

/// New sandboxed vault/key change from document-picker key bytes; no filesystem path.
pub(crate) fn new_keyfile_credentials(bytes: &[u8]) -> Result<VaultCredentials, String> {
    if bytes.is_empty() || bytes.len() > MAX_KEY_FILE_BYTES as usize {
        return Err("Invalid key file size".into());
    }
    let master = Zeroizing::new(master_key_from_keyfile(bytes));
    let parameters = active_kdf_parameters();
    Ok(VaultCredentials::Session {
        encryption_key: encryption_key_from_master(&master),
        salt: <[u8; SALT_LEN]>::generate(),
        kdf: KDF_KEYFILE,
        memory_kib: parameters.memory_kib,
        iterations: parameters.iterations,
        parallelism: parameters.parallelism,
    })
}

/// Bind an already-derived key-file master key to this vault's header, so
/// unlocking does not read and hash the key file a second time. Returns
/// `None` when the vault is not protected by a key file.
pub(crate) fn keyfile_session(encrypted: &[u8], master: &[u8; 32]) -> Option<VaultCredentials> {
    let header = VaultHeader::parse(encrypted).ok()?;
    (header.kdf == KDF_KEYFILE).then(|| header.session(encryption_key_from_master(master)))
}

/// Whether this unlocked session came from a master password, so the person can
/// be re-verified with `password_matches`. Key-file sessions cannot.
pub(crate) fn password_session(credentials: &VaultCredentials) -> bool {
    matches!(credentials, VaultCredentials::Session { kdf, .. } if *kdf != KDF_KEYFILE)
}

/// Whether `password` derives this unlocked session's key: re-verifies the person
/// without reading or decrypting the vault. Key-file sessions never match.
pub(crate) fn password_matches(credentials: &VaultCredentials, password: &str) -> bool {
    let VaultCredentials::Session {
        encryption_key,
        salt,
        kdf,
        memory_kib,
        iterations,
        parallelism,
    } = credentials
    else {
        return false;
    };
    if *kdf == KDF_KEYFILE {
        return false;
    }
    let Some(master) = master_key_from_password_with_params(
        password,
        salt,
        *memory_kib,
        *iterations,
        *parallelism,
    ) else {
        return false;
    };
    let mut master = Zeroizing::new(master);
    let derived = Zeroizing::new(encryption_key_from_master(&master));
    master.zeroize();
    subtle::ConstantTimeEq::ct_eq(&derived[..], &encryption_key[..]).into()
}

/// Whether `key` (the master password, or the key file at a path) derives
/// this unlocked session's key: re-verifies the person before an irreversible
/// change without reading or decrypting the vault. A password never matches a
/// key-file session, and a key file never matches a password session.
pub(crate) fn credentials_match(credentials: &VaultCredentials, key: &PasswordType) -> bool {
    match key {
        PasswordType::Password(password) => password_matches(credentials, password),
        PasswordType::Key(path) => {
            let VaultCredentials::Session {
                encryption_key,
                kdf,
                ..
            } = credentials
            else {
                return false;
            };
            if *kdf != KDF_KEYFILE {
                return false;
            }
            let Ok(master) = try_keyfile_master_key(path, false) else {
                return false;
            };
            let master = Zeroizing::new(master);
            let derived = Zeroizing::new(encryption_key_from_master(&master));
            subtle::ConstantTimeEq::ct_eq(&derived[..], &encryption_key[..]).into()
        }
    }
}

pub(crate) fn cached_credentials(
    encrypted: &[u8],
    encryption_key: [u8; 32],
) -> Result<VaultCredentials, String> {
    Ok(VaultHeader::parse(encrypted)?.session(encryption_key))
}

fn encryption_master(key_pass: &PasswordType, salt: &[u8]) -> Result<[u8; 32], String> {
    match key_pass {
        PasswordType::Password(pass) => Ok(master_key_from_password(pass, salt)),
        PasswordType::Key(key) => try_keyfile_master_key(key, false),
    }
}

pub fn try_encrypt_file_in_place(
    key_pass: &mut VaultCredentials,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut plaintext = Zeroizing::new(plaintext);
    let len = plaintext.len();
    if plaintext.capacity() - len >= ENCRYPTED_FILE_OVERHEAD {
        // Frame within the caller's allocation: no copy or reallocation.
        plaintext.resize(len + HEADER_LEN, 0);
        plaintext.copy_within(..len, HEADER_LEN);
        return try_encrypt_framed(key_pass, SecretBuffer::from(plaintext));
    }
    let mut framed = framed_plaintext(len);
    framed.extend_from_slice(&plaintext);
    drop(plaintext);
    try_encrypt_framed(key_pass, framed)
}

/// A plaintext buffer with the vault header reserved in front and room for
/// `payload_capacity` bytes plus the tag, so encryption neither moves nor
/// reallocates the serialized document.
pub(crate) fn framed_plaintext(payload_capacity: usize) -> SecretBuffer {
    let mut framed =
        SecretBuffer::with_capacity(payload_capacity.saturating_add(ENCRYPTED_FILE_OVERHEAD));
    framed.extend_from_slice(&[0; HEADER_LEN]);
    framed
}

/// The serialized payload length of a buffer from [`framed_plaintext`].
pub(crate) fn framed_payload_len(framed: &SecretBuffer) -> usize {
    framed.len().saturating_sub(HEADER_LEN)
}

/// Encrypt a [`framed_plaintext`] buffer in place, then fill in its header.
pub(crate) fn try_encrypt_framed(
    key_pass: &mut VaultCredentials,
    framed: SecretBuffer,
) -> Result<Vec<u8>, String> {
    encrypt_framed_version(key_pass, framed, VAULT_VERSION)
}

/// Turn supplied credentials into cached session credentials (running the KDF
/// with a fresh salt, exactly as a save would). Cached credentials are unchanged.
pub(crate) fn ensure_session(key_pass: &mut VaultCredentials) -> Result<(), String> {
    if !key_pass.cached() {
        encrypt_framed_version(key_pass, framed_plaintext(0), VAULT_VERSION)?;
    }
    Ok(())
}

/// Whether two credentials are the same cached key with the same KDF header.
pub(crate) fn same_session(left: &VaultCredentials, right: &VaultCredentials) -> bool {
    match (left, right) {
        (
            VaultCredentials::Session {
                encryption_key: a,
                salt: sa,
                kdf: ka,
                memory_kib: ma,
                iterations: ia,
                parallelism: pa,
            },
            VaultCredentials::Session {
                encryption_key: b,
                salt: sb,
                kdf: kb,
                memory_kib: mb,
                iterations: ib,
                parallelism: pb,
            },
        ) => {
            bool::from(subtle::ConstantTimeEq::ct_eq(&a[..], &b[..]))
                && (sa, ka, ma, ia, pa) == (sb, kb, mb, ib, pb)
        }
        _ => false,
    }
}

/// Encrypt a transaction-storage manifest. It reuses the vault header (so the
/// same password or key file opens it) with its own file version, authenticated
/// as associated data, and a domain-separated key.
pub(crate) fn encrypt_storage_manifest(
    key_pass: &mut VaultCredentials,
    bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let mut framed = framed_plaintext(bytes.len());
    framed.extend_from_slice(bytes);
    encrypt_framed_version(key_pass, framed, STORAGE_MANIFEST_VERSION)
}

/// Whether `bytes` start like a transaction-storage manifest (not authenticated).
pub(crate) fn is_storage_manifest(bytes: &[u8]) -> bool {
    bytes.starts_with(VAULT_MAGIC) && bytes.get(8) == Some(&STORAGE_MANIFEST_VERSION)
}

fn encrypt_framed_version(
    key_pass: &mut VaultCredentials,
    mut framed: SecretBuffer,
    version: u8,
) -> Result<Vec<u8>, String> {
    if framed.len() < HEADER_LEN {
        return Err("encryption failure".to_string());
    }
    let cached = match key_pass {
        VaultCredentials::Session {
            encryption_key,
            salt,
            kdf,
            memory_kib,
            iterations,
            parallelism,
        } => Some((
            Zeroizing::new(*encryption_key),
            *salt,
            *kdf,
            KdfParameters {
                memory_kib: *memory_kib,
                iterations: *iterations,
                parallelism: *parallelism,
            },
        )),
        _ => None,
    };
    let parameters = cached
        .as_ref()
        .map(|(_, _, _, parameters)| *parameters)
        .unwrap_or_else(active_kdf_parameters);
    let salt = cached
        .as_ref()
        .map_or_else(<[u8; SALT_LEN]>::generate, |(_, salt, _, _)| *salt);
    let kdf = match cached.as_ref() {
        Some((_, _, kdf, _)) => *kdf,
        None => match key_pass.supplied()? {
            PasswordType::Password(_) => KDF_ARGON2ID,
            PasswordType::Key(_) => KDF_KEYFILE,
        },
    };
    let mut enc_key = if let Some((key, _, _, _)) = cached.as_ref() {
        **key
    } else {
        let mut master_key = encryption_master(key_pass.supplied()?, &salt)?;
        let key = encryption_key_from_master(&master_key);
        master_key.zeroize();
        key
    };
    let mut session_key = Zeroizing::new(enc_key);
    let cipher = XChaCha20Poly1305::new((&*file_key(&enc_key, version)).into());
    enc_key.zeroize();
    let nonce = XNonce::generate();
    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(VAULT_MAGIC);
    header[8] = version;
    header[9] = kdf;
    header[10..14].copy_from_slice(&parameters.memory_kib.to_be_bytes());
    header[14..18].copy_from_slice(&parameters.iterations.to_be_bytes());
    header[18..22].copy_from_slice(&parameters.parallelism.to_be_bytes());
    header[22..22 + SALT_LEN].copy_from_slice(&salt);
    header[22 + SALT_LEN..HEADER_LEN].copy_from_slice(&nonce);
    // Reserve the tag while the buffer still holds plaintext; growth wipes.
    framed.reserve(ENCRYPTED_FILE_OVERHEAD - HEADER_LEN);
    let Ok(tag) =
        cipher.encrypt_inout_detached(&nonce, &header, (&mut framed[HEADER_LEN..]).into())
    else {
        session_key.zeroize();
        return Err("encryption failure".to_string());
    };
    framed[..HEADER_LEN].copy_from_slice(&header);
    framed.extend_from_slice(&tag);
    if !matches!(key_pass, VaultCredentials::Session { .. }) {
        *key_pass = VaultCredentials::Session {
            encryption_key: *session_key,
            salt,
            kdf,
            memory_kib: parameters.memory_kib,
            iterations: parameters.iterations,
            parallelism: parameters.parallelism,
        };
    }
    session_key.zeroize();
    Ok(std::mem::take(&mut *framed.into_inner()))
}

/// The authenticated vault header: magic, version, KDF parameters, salt, and
/// nonce, followed by the ciphertext and tag. Parsing validates untrusted
/// metadata without running the password KDF.
struct VaultHeader<'a> {
    kdf: u8,
    parameters: KdfParameters,
    salt: [u8; SALT_LEN],
    nonce: XNonce,
    /// The complete header, authenticated as associated data.
    header: &'a [u8],
    ciphertext: &'a [u8],
}
impl<'a> VaultHeader<'a> {
    fn parse(encrypted: &'a [u8]) -> Result<Self, &'static str> {
        if encrypted.len() < HEADER_LEN + 16 || !encrypted.starts_with(VAULT_MAGIC) {
            return Err("invalid or truncated encrypted vault header");
        }
        if !matches!(encrypted[8], VAULT_VERSION | STORAGE_MANIFEST_VERSION) {
            return Err("unsupported encrypted vault version");
        }
        let (header, ciphertext) = encrypted.split_at(HEADER_LEN);
        let word = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let parameters = KdfParameters {
            memory_kib: word(10),
            iterations: word(14),
            parallelism: word(18),
        };
        let kdf = header[9];
        if !matches!(kdf, KDF_KEYFILE | KDF_ARGON2ID)
            || !(8 * 1024..=1024 * 1024).contains(&parameters.memory_kib)
            || !(1..=10).contains(&parameters.iterations)
            || !(1..=16).contains(&parameters.parallelism)
        {
            return Err("unsupported or unsafe vault KDF parameters");
        }
        let (salt, nonce) = header[22..].split_at(SALT_LEN);
        Ok(Self {
            kdf,
            parameters,
            salt: salt.try_into().map_err(|_| "invalid vault salt")?,
            nonce: XNonce::try_from(nonce).map_err(|_| "invalid vault nonce")?,
            header,
            ciphertext,
        })
    }
    /// Cached credentials binding `encryption_key` to this header.
    fn session(&self, encryption_key: [u8; 32]) -> VaultCredentials {
        VaultCredentials::Session {
            encryption_key,
            salt: self.salt,
            kdf: self.kdf,
            memory_kib: self.parameters.memory_kib,
            iterations: self.parameters.iterations,
            parallelism: self.parameters.parallelism,
        }
    }
    /// Whether cached credentials were derived for exactly this header.
    fn matches(&self, credentials: &VaultCredentials) -> Option<Zeroizing<[u8; 32]>> {
        match credentials {
            VaultCredentials::Session {
                encryption_key,
                salt,
                kdf,
                memory_kib,
                iterations,
                parallelism,
            } if *salt == self.salt
                && *kdf == self.kdf
                && *memory_kib == self.parameters.memory_kib
                && *iterations == self.parameters.iterations
                && *parallelism == self.parameters.parallelism =>
            {
                Some(Zeroizing::new(*encryption_key))
            }
            _ => None,
        }
    }
}

/// Inspect untrusted format metadata without running the password KDF. Only
/// single-file snapshots pass: a transaction-storage manifest is never a
/// portable, uploadable, or transferable vault.
pub fn validate_vault_header(encrypted: &[u8]) -> Result<(), &'static str> {
    if is_storage_manifest(encrypted) {
        return Err(TRANSACTION_STORAGE_UNSUPPORTED);
    }
    VaultHeader::parse(encrypted).map(|_| ())
}

/// [`validate_vault_header`] for a vault in the host's own storage, which may
/// also be a transaction-storage manifest. Never for transferred files.
pub(crate) fn validate_stored_vault_header(encrypted: &[u8]) -> Result<(), &'static str> {
    VaultHeader::parse(encrypted).map(|_| ())
}

/// The key that encrypts a file of `version`; manifests never share the
/// snapshot key.
fn file_key(encryption_key: &[u8; 32], version: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(if version == STORAGE_MANIFEST_VERSION {
        blake3::derive_key(STORAGE_MANIFEST_KEY, encryption_key)
    } else {
        *encryption_key
    })
}

pub fn decrypt_file(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    decrypt_version(key_pass, encrypted, VAULT_VERSION)
}

/// Decrypt a transaction-storage manifest, deriving and caching the session
/// exactly like [`decrypt_file`].
pub(crate) fn decrypt_storage_manifest(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    decrypt_version(key_pass, encrypted, STORAGE_MANIFEST_VERSION)
}

fn decrypt_version(
    key_pass: &mut VaultCredentials,
    encrypted: &[u8],
    version: u8,
) -> Option<Zeroizing<Vec<u8>>> {
    let header = VaultHeader::parse(encrypted).ok()?;
    if header.header[8] != version {
        return None;
    }
    let cached_key = header.matches(key_pass);
    let mut enc_key = if let Some(key) = cached_key.as_ref() {
        **key
    } else {
        let mut master = match (&*key_pass, header.kdf) {
            (VaultCredentials::Unlock(PasswordType::Password(password)), KDF_ARGON2ID) => {
                master_key_from_password_with_params(
                    password,
                    &header.salt,
                    header.parameters.memory_kib,
                    header.parameters.iterations,
                    header.parameters.parallelism,
                )?
            }
            (VaultCredentials::Unlock(PasswordType::Key(key)), KDF_KEYFILE) => {
                try_keyfile_master_key(key, false).ok()?
            }
            _ => return None,
        };
        let key = encryption_key_from_master(&master);
        master.zeroize();
        key
    };
    let session_key = Zeroizing::new(enc_key);
    let cipher = XChaCha20Poly1305::new((&*file_key(&enc_key, version)).into());
    enc_key.zeroize();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &header.nonce,
                Payload {
                    msg: header.ciphertext,
                    aad: header.header,
                },
            )
            .ok()?,
    );
    if !matches!(key_pass, VaultCredentials::Session { .. }) {
        *key_pass = header.session(*session_key);
    }
    Some(plaintext)
}

/// A transaction-storage subkey for `purpose`, bound to the vault identity and
/// key epoch. Fixed, versioned BLAKE3 contexts keep every purpose, the manifest
/// key, and the portable snapshot key independent of each other.
pub(crate) fn storage_key(
    credentials: &VaultCredentials,
    purpose: &'static str,
    vault_id: &[u8; 16],
    epoch: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let VaultCredentials::Session { encryption_key, .. } = credentials else {
        return Err("transaction storage requires an unlocked session".into());
    };
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(encryption_key);
    material[32..48].copy_from_slice(vault_id);
    material[48..].copy_from_slice(epoch);
    Ok(Zeroizing::new(blake3::derive_key(purpose, &*material)))
}

/// One independently authenticated storage object: a fresh random 192-bit
/// nonce, ciphertext, and tag. `aad` carries the object's complete identity.
pub(crate) fn seal_storage(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = XNonce::generate();
    let mut sealed = Vec::with_capacity(NONCE_LEN + plaintext.len() + 16);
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
    if sealed.len() < NONCE_LEN + 16 {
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
    if sealed.len() < NONCE_LEN + 16 {
        return None;
    }
    let (nonce, rest) = sealed.split_at_mut(NONCE_LEN);
    let (body, tag) = rest.split_at_mut(rest.len() - 16);
    let nonce = XNonce::try_from(&nonce[..]).ok()?;
    let tag = chacha20poly1305::Tag::try_from(&tag[..]).ok()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(&nonce, aad, body.into(), &tag)
        .ok()?;
    Some(&sealed[NONCE_LEN..sealed.len() - 16])
}

#[cfg(test)]
#[path = "encryption_tests.rs"]
mod test;
