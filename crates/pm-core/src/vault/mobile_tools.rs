//! Mobile-only workflows: local settings, the generator, and byte-based file
//! transfers (the app owns document pickers; Rust never sees their paths).
use super::*;

const SETTINGS_FILE: &str = "mobile-settings.json";
const MAX_TRANSFER_BYTES: usize = MAX_MOBILE_TRANSFER_BYTES;
/// Encrypted backups start with a 9-byte container header.
const BACKUP_HEADER_BYTES: usize = 9;
/// Recovery copies saved by a credential change; the sync engine treats this
/// prefix as a copy that never syncs implicitly.
pub(super) use persistence::REKEY_RECOVERY_PREFIX;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct MobileSettings {
    pub unlock_seconds: u64,
    pub clipboard_seconds: u64,
    pub history_limit: usize,
    pub trash_days: u64,
    pub generator_length: u8,
    pub passphrase_words: u8,
    /// Seconds the vault stays unlocked after leaving the app; 0 locks at once.
    /// Turning the screen off always locks immediately.
    pub leave_lock_seconds: u64,
}

/// Each numeric mobile setting with its allowed range and default. Loading,
/// saving and the app's settings screen (through `mobile_policy`) all read
/// this one table; generator settings use the shared generator policy.
const SETTINGS: [(&str, std::ops::RangeInclusive<u64>, u64); 5] = [
    ("unlock_seconds", 15..=86400, 300),
    ("leave_lock_seconds", 0..=300, 30),
    // Zero turns copying off, as the desktop clipboard timeout does.
    ("clipboard_seconds", 0..=300, 30),
    ("history_limit", 0..=1000, 10),
    ("trash_days", 0..=36500, 0),
];

fn default_of(key: &str) -> u64 {
    SETTINGS
        .iter()
        .find(|(name, ..)| *name == key)
        .map(|(.., default)| *default)
        .expect("a listed setting")
}

impl Default for MobileSettings {
    fn default() -> Self {
        Self {
            unlock_seconds: default_of("unlock_seconds"),
            clipboard_seconds: default_of("clipboard_seconds"),
            history_limit: default_of("history_limit") as usize,
            trash_days: default_of("trash_days"),
            generator_length: crate::password::DEFAULT_LENGTH,
            passphrase_words: crate::password::DEFAULT_WORDS,
            leave_lock_seconds: default_of("leave_lock_seconds"),
        }
    }
}

/// Setting ranges, defaults and file limits for the app's own checks.
pub(super) fn policy_json() -> Value {
    let settings: serde_json::Map<_, _> = SETTINGS
        .iter()
        .map(|(name, range, default)| {
            (
                (*name).to_owned(),
                json!({ "min": range.start(), "max": range.end(), "default": default }),
            )
        })
        .collect();
    json!({
        "settings": settings,
        "transfer_bytes": MAX_TRANSFER_BYTES,
        "attachment_bytes": super::attachments::MAX_ATTACHMENT_BYTES,
    })
}

impl MobileSettings {
    pub fn load(directory: &Path) -> Result<Self, String> {
        let path = directory.join(SETTINGS_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = crate::file::read_bounded_file(&path, 4096)
            .map_err(|_| "Could not read mobile settings")?;
        let settings: Self =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid mobile settings")?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn save(&self, directory: &Path) -> Result<(), String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "Could not encode settings")?;
        crate::file::write_private(&directory.join(SETTINGS_FILE), &bytes, true)
    }

    fn validate(&self) -> Result<(), String> {
        let value = |key: &str| match key {
            "unlock_seconds" => self.unlock_seconds,
            "leave_lock_seconds" => self.leave_lock_seconds,
            "clipboard_seconds" => self.clipboard_seconds,
            "history_limit" => self.history_limit as u64,
            "trash_days" => self.trash_days,
            _ => unreachable!("every listed setting has a field"),
        };
        if !SETTINGS
            .iter()
            .all(|(key, range, _)| range.contains(&value(key)))
            || !crate::password::LENGTH_RANGE.contains(&self.generator_length)
            || !crate::password::WORDS_RANGE.contains(&self.passphrase_words)
        {
            return Err("Settings outside supported limits".into());
        }
        Ok(())
    }
}

/// Generator options; anything omitted uses the saved mobile defaults.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct GeneratorOptions {
    passphrase: bool,
    words: Option<u64>,
    separator: Option<String>,
    length: Option<u64>,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols_enabled: bool,
    symbols: Option<String>,
    exclude_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            passphrase: false,
            words: None,
            separator: None,
            length: None,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols_enabled: true,
            symbols: None,
            exclude_ambiguous: crate::password::EXCLUDE_AMBIGUOUS,
        }
    }
}

impl GeneratorOptions {
    pub fn generate(&self, defaults: &MobileSettings) -> Result<Value, String> {
        let value = SecretString::from(self.value(defaults)?);
        Ok(json!({
            "password": value,
            "assessment": crate::password::password_strength_output(&value),
        }))
    }

    fn value(&self, defaults: &MobileSettings) -> Result<String, String> {
        use crate::password::{DEFAULT_SEPARATOR, DEFAULT_SYMBOLS, length_error, words_error};
        // Limits are the shared generator's; this only narrows JSON numbers.
        if self.passphrase {
            let words = self.words.unwrap_or(defaults.passphrase_words.into());
            let words = u8::try_from(words).map_err(|_| words_error())?;
            let separator = self.separator.as_deref().unwrap_or(DEFAULT_SEPARATOR);
            return crate::password::generate_passphrase(words, separator);
        }
        let length = self.length.unwrap_or(defaults.generator_length.into());
        let length = u8::try_from(length).map_err(|_| length_error())?;
        let options = crate::password::PasswordOptions {
            uppercase: self.uppercase,
            lowercase: self.lowercase,
            digits: self.digits,
            symbols: self
                .symbols_enabled
                .then(|| self.symbols.as_deref().unwrap_or(DEFAULT_SYMBOLS)),
            exclude_ambiguous: self.exclude_ambiguous,
        };
        crate::password::generate_password_with_options(length, &options)
    }
}

/// A new random key file, returned as raw reply content.
pub(super) fn new_key_file() -> Value {
    binary_reply(Zeroizing::new(rand::random::<[u8; 32]>().to_vec()))
}

/// A password sent as UTF-8 key material. The bytes move into the string
/// without a copy, and are wiped if they are not valid UTF-8.
pub(super) fn password(mut key: Payload) -> Result<Zeroizing<String>, String> {
    String::from_utf8(std::mem::take(&mut *key))
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            "Password is not valid UTF-8".to_owned()
        })
}

fn password_credentials(mut password: Zeroizing<String>) -> VaultCredentials {
    // The credentials own and wipe the string from here on.
    PasswordType::Password(std::mem::take(&mut *password)).into()
}

/// Credentials for a new vault, backup, or rekey: a fresh key file or a
/// password that meets the new-password policy.
pub(super) fn new_credentials(
    credential: Credential,
    key: Payload,
) -> Result<VaultCredentials, String> {
    match credential {
        Credential::KeyFile => crate::encryption::keyfile_bytes_credentials(&key),
        Credential::Password => {
            let password = password(key)?;
            validate_new_password(&password)?;
            Ok(password_credentials(password))
        }
    }
}

/// Credentials that open existing encrypted bytes.
pub(super) fn existing_credentials(
    credential: Credential,
    key: Payload,
) -> Result<VaultCredentials, String> {
    match credential {
        Credential::KeyFile => crate::encryption::keyfile_bytes_credentials(&key),
        Credential::Password => Ok(password_credentials(password(key)?)),
    }
}

fn transfer(bytes: Zeroizing<Vec<u8>>, what: &str) -> Result<Value, String> {
    if bytes.len() > MAX_TRANSFER_BYTES {
        return Err(format!("{what} exceeds the 16 MiB mobile transfer limit"));
    }
    Ok(binary_reply(bytes))
}

impl MobileState {
    pub(super) fn restore_backup(
        &mut self,
        bytes: &[u8],
        credential: Credential,
        key: Payload,
    ) -> Result<Value, String> {
        if bytes.len() < BACKUP_HEADER_BYTES {
            return Err("Invalid backup".into());
        }
        let mut key = existing_credentials(credential, key)?;
        let name =
            backup::decode_backup(bytes, &mut key, &self.directory).map_err(|e| e.to_string())?;
        self.lock();
        Ok(json!({ "vault": name }))
    }

    pub(super) fn export_items(&mut self, json: bool, confirmed: bool) -> Result<Value, String> {
        if !confirmed {
            return Err("Confirm plaintext export".into());
        }
        let bytes = self
            .vault()?
            .export_bytes(json)
            .map_err(|e| e.to_string())?;
        transfer(bytes, "File")
    }

    /// Previews an import, or applies one only if it matches the last preview.
    pub(super) fn import_items(
        &mut self,
        bytes: &[u8],
        conflicts: ConflictPolicy,
        preview: bool,
        review_token: Option<String>,
    ) -> Result<Value, String> {
        if bytes.len() > MAX_TRANSFER_BYTES {
            return Err("Import exceeds the 16 MiB mobile transfer limit".into());
        }
        let contents = std::str::from_utf8(bytes).map_err(|_| "Import must be UTF-8")?;
        let history_limit = self.settings.history_limit;
        let review = if preview {
            None
        } else {
            let previewed = self
                .opened_mut()
                .and_then(|opened| opened.import_review.take())
                .ok_or("Preview this import first")?;
            if review_token.as_deref() != Some(previewed.as_str()) {
                return Err(crate::vault::import::REVIEW_CHANGED.into());
            }
            Some(previewed)
        };
        // The vault checks the file, duplicate policy and its own state
        // against the preview, exactly as for desktop imports.
        let mut report = self.with_unlocked(|vault, credentials| {
            vault.import_contents(
                contents,
                conflicts,
                preview,
                review.as_deref(),
                history_limit,
                credentials,
            )
        })?;
        if !preview {
            return Ok(json!({ "report": report }));
        }
        let token = report.review.take();
        if let Some(opened) = self.opened_mut() {
            opened.import_review.clone_from(&token);
        }
        Ok(json!({ "report": report, "review_token": token }))
    }

    pub(super) fn backup_create(&mut self, mut key: VaultCredentials) -> Result<Value, String> {
        let bytes = self
            .vault()?
            .backup_bytes(&mut key, MAX_BACKUP_BYTES)
            .map_err(|e| e.to_string())?;
        transfer(Zeroizing::new(bytes), "File")
    }

    /// Rewraps the data key under new credentials after saving a recovery
    /// copy, then locks. The copy still opens with the old credentials; the app
    /// offers to delete it once the new ones have unlocked the vault.
    pub(super) fn rekey(&mut self, candidate: VaultCredentials) -> Result<Value, String> {
        if !self.primary_unlock() {
            return Err(
                "Unlock with your original password or key file before changing credentials".into(),
            );
        }
        // The new key block first: until it exists nothing has changed, so a
        // refusal (such as a saturated derivation budget) keeps the session
        // and leaves no recovery copy behind.
        let replacement = self
            .with_unlocked(|_, credentials| crate::encryption::rewrap(credentials, &candidate))?;
        let vault = self.vault()?;
        let recovery = self.directory.join(format!(
            "{}{}-{}.enc",
            REKEY_RECOVERY_PREFIX,
            hex::encode(vault.vault_id()),
            hex::encode(rand::random::<[u8; 8]>())
        ));
        let original = vault
            .sync_snapshot()
            .map_err(|_| "Could not read recovery snapshot")?;
        crate::file::write_private(&recovery, &original, false)?;
        let result = self
            .with_unlocked(|vault, credentials| vault.rekey_credentials(credentials, replacement));
        self.lock();
        result?;
        Ok(json!({ "locked": true }))
    }

    /// Replaces the data key, keeping the password or key file, which `key`
    /// must supply again. The session stays open; biometric material made
    /// before stops working, so the app asks for a new enrollment.
    pub(super) fn rotate_data_key(
        &mut self,
        credential: Credential,
        key: Payload,
        confirmed: bool,
    ) -> Result<Value, String> {
        if !confirmed {
            return Err("Confirm replacing the encryption key".into());
        }
        let current = existing_credentials(credential, key)?;
        self.with_unlocked(|vault, credentials| vault.rotate_data_key_with(credentials, &current))?;
        Ok(json!({ "rotated": true }))
    }

    /// Counts this vault's recovery copies ([`persistence::recovery_copies`]):
    /// rekey copies and the copies sync and conflict resolution keep.
    pub(super) fn rekey_recovery(&self) -> Result<Value, String> {
        let copies = persistence::recovery_copies(&self.directory, self.vault()?)?;
        Ok(json!({ "copies": copies.len() }))
    }

    /// Deletes this vault's recovery copies, which keep earlier passwords and
    /// key files usable ([`persistence::delete_recovery_copies`]). Requires
    /// the current credentials, so a biometric session cannot remove them.
    pub(super) fn delete_rekey_recovery(&mut self, confirmed: bool) -> Result<Value, String> {
        if !self.primary_unlock() || !confirmed {
            return Err("Original credential and confirmation required".into());
        }
        let deleted = persistence::delete_recovery_copies(&self.directory, self.vault()?)?;
        Ok(json!({ "deleted": deleted }))
    }

    /// Removes the local vault and its sync checkpoint (server and vault ID).
    pub(super) fn delete_vault(&mut self, confirmed: bool) -> Result<Value, String> {
        if !self.primary_unlock() || !confirmed {
            return Err("Original credential and confirmation required".into());
        }
        let vault = self.vault()?;
        let name = vault.metadata.filename.clone();
        // Removing the vault's manifest deletes the vault; its storage
        // directory and snapshot go next.
        let path = self.path(&name)?;
        fs::remove_file(&path).map_err(|_| "Could not remove vault")?;
        self.lock();
        let storage = persistence::remove_transaction_storage(&self.directory, &name)
            .map_err(|_| "Vault deleted, but its storage files could not all be removed");
        crate::cloud::remove_binding(&path)?;
        storage?;
        Ok(json!({ "deleted": true }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    const PASSWORD: &str = "Synthetic-Mobile-Tools-9274!";
    fn request(api: &mut MobileVault, value: Value) -> Value {
        keyed(api, value).unwrap()
    }
    fn command(api: &mut MobileVault, command: ServerCommand) -> Value {
        vault_command(api, command).unwrap()
    }
    fn fixture() -> (tempfile::TempDir, MobileVault, String) {
        let directory = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(directory.path().to_owned()).unwrap();
        let name = request(&mut api, json!({"op":"create","password":PASSWORD}))["vault"]
            .as_str()
            .unwrap()
            .to_owned();
        (directory, api, name)
    }
    fn field(name: &str, value: &str, secret: bool) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            secret,
        }
    }
    fn add(api: &mut MobileVault, name: &str, kind: ItemKind) -> usize {
        let entry = TypedEntry {
            entry: crate::types::PasswordEntry {
                name: name.into(),
                username: Some("user".into()),
                password: "old-secret".into(),
                url: Some("https://example.com".into()),
                notes: Some("synthetic notes".into()),
                copy: false,
            },
            kind,
            additional_urls: vec!["https://alt.example.com".into()],
            custom_fields: vec![
                field("environment", "test", false),
                field("private", "hidden-value", true),
            ],
            tags: vec![],
            favorite: false,
        };
        command(
            api,
            ServerCommand::Add {
                entry,
                copy_timeout: 0,
                check_strength: false,
            },
        );
        list(api).unwrap()["items"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["id"]
            .as_u64()
            .unwrap() as usize
    }
    #[test]
    fn cancellation_locks_the_owner_and_interrupts_pending_network_work() {
        static CANCEL: Cancellation = Cancellation::new();
        let (_directory, mut api, _) = fixture();
        api.set_cancellation(&CANCEL);
        CANCEL.signal();
        assert!(api.call(r#"{"op":"status"}"#).is_err());
        assert!(api.state().vault().is_err());
        request(&mut api, json!({"op":"lock"}));
        assert!(!Ticket::new(Some(&CANCEL)).cancelled());
        // A waiter is woken by the signal itself, not by polling, and a
        // request that started before a signal stays cancelled after `lock`.
        let flag: &'static Cancellation = Box::leak(Box::new(Cancellation::new()));
        let ticket = Ticket::new(Some(flag));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(10));
                flag.signal();
                flag.clear();
            });
            let started = Instant::now();
            assert!(
                mobile_runtime()
                    .unwrap()
                    .block_on(interruptible(&ticket, std::future::pending::<()>()))
                    .is_err()
            );
            assert!(started.elapsed() < Duration::from_secs(5));
        });
        assert!(ticket.cancelled());
        assert!(!Ticket::new(Some(flag)).cancelled());
    }
    #[test]
    fn deleting_a_vault_removes_its_sync_settings_and_rekey_copies_can_be_removed() {
        let (directory, mut api, name) = fixture();
        let vault = directory.path().join(&name);
        let checkpoint = vault.with_extension("sync.json");
        // An unrelated vault's checkpoint survives.
        let other = directory.path().join("other.sync.json");
        fs::write(&other, b"{}").unwrap();
        request(
            &mut api,
            json!({"op":"rekey","password":"Replacement-Mobile-Tools-9274!"}),
        );
        // A recovery copy from an older build cannot be attributed and is kept.
        let legacy = directory.path().join("rekey-recovery-0123.enc");
        fs::write(&legacy, b"legacy").unwrap();
        assert!(
            api.call(r#"{"op":"rekey_recovery"}"#).is_err(),
            "rekey locks the vault"
        );
        request(
            &mut api,
            json!({"op":"unlock","vault":name,"password":"Replacement-Mobile-Tools-9274!"}),
        );
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            1
        );
        assert!(
            api.call(r#"{"op":"delete_rekey_recovery"}"#).is_err(),
            "deletion must be confirmed"
        );
        let copy = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(REKEY_RECOVERY_PREFIX)
                    && *path != legacy
            })
            .unwrap();
        // The copy still opens with the old password until it is deleted.
        let mut old = VaultCredentials::from(PasswordType::Password(PASSWORD.into()));
        assert!(decrypt_file(&mut old, &fs::read(&copy).unwrap()).is_ok());
        // While the copy itself is the open vault, it is never listed or deleted.
        let copy_name = copy.file_name().unwrap().to_str().unwrap().to_owned();
        request(
            &mut api,
            json!({"op":"unlock","vault":copy_name,"password":PASSWORD}),
        );
        // Unlocking converted the portable copy to transaction storage.
        let storage = directory.path().join(format!("{copy_name}.storage"));
        let snapshot = copy.with_extension("snapshot");
        assert!(storage.is_dir() && snapshot.is_file());
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            0
        );
        assert_eq!(
            request(
                &mut api,
                json!({"op":"delete_rekey_recovery","confirmed":true})
            )["deleted"],
            0
        );
        assert!(copy.exists());
        request(
            &mut api,
            json!({"op":"unlock","vault":name,"password":"Replacement-Mobile-Tools-9274!"}),
        );
        // A cleanup step that fails (the snapshot cache cannot be removed)
        // still lets the others run, and keeps the copy listed for a retry.
        fs::remove_file(&snapshot).unwrap();
        fs::create_dir(&snapshot).unwrap();
        fs::write(snapshot.join("blocker"), b"x").unwrap();
        let (error, events) = persistence::with_trace(|| {
            api.call(&json!({"op":"delete_rekey_recovery","confirmed":true}).to_string())
                .unwrap_err()
        });
        assert!(error.contains("Try again"), "{error}");
        assert_eq!(
            events,
            ["remove storage", "sync directory"],
            "the manifest is not touched"
        );
        assert!(
            copy.exists(),
            "the manifest stays, so a retry finds the copy"
        );
        assert!(!storage.exists(), "the other cleanup steps still ran");
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            1
        );
        // The retry finds the storage gone and the old-key snapshot back in
        // place. Its removal is synced before the manifest goes, so a crash
        // can never persist the manifest's removal alone. Here the final
        // sync after the manifest's removal fails (the second directory
        // sync), so the call reports an error.
        fs::remove_dir_all(&snapshot).unwrap();
        fs::write(&snapshot, b"old-key snapshot").unwrap();
        let ((error, _), events) = persistence::with_trace(|| {
            persistence::with_storage_fault(Some(1), || {
                api.call(&json!({"op":"delete_rekey_recovery","confirmed":true}).to_string())
                    .unwrap_err()
            })
        });
        assert!(error.contains("Try again"), "{error}");
        assert_eq!(
            events,
            ["remove snapshot", "sync directory", "remove manifest"],
            "the final directory sync failed"
        );
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            0,
            "nothing is listed any more"
        );
        // The retry has no copy left to delete, yet syncs the directory
        // before it reports success.
        let (reply, events) = persistence::with_trace(|| {
            request(
                &mut api,
                json!({"op":"delete_rekey_recovery","confirmed":true}),
            )
        });
        assert_eq!(reply["deleted"], 0);
        assert_eq!(events, ["sync directory"]);
        assert!(!copy.exists() && legacy.exists());
        assert!(
            !storage.exists() && !snapshot.exists(),
            "the converted copy's storage and snapshot are removed with it"
        );
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            0
        );
        let binding = json!({
            "server_url": "https://sync.example.com",
            "vault_id": name.trim_end_matches(".enc"),
            "enabled": false,
        });
        fs::write(&checkpoint, binding.to_string()).unwrap();
        // A background sync of a disabled vault reports it without a network request.
        let skipped = request(
            &mut api,
            json!({"op":"sync","server":"https://127.0.0.1:9","token":"1".repeat(64),"if_enabled":true}),
        );
        assert_eq!(skipped["disabled"], true);
        // An explicit sync still refuses instead of reporting success.
        assert!(
            api.call(
                &json!({"op":"sync","server":"https://127.0.0.1:9","token":"1".repeat(64)})
                    .to_string()
            )
            .is_err()
        );
        assert!(
            !request(&mut api, json!({"op":"sync_status"}))["enabled"]
                .as_bool()
                .unwrap()
        );
        request(&mut api, json!({"op":"delete_vault","confirmed":true}));
        assert!(!vault.exists() && !checkpoint.exists() && other.exists());
        // Without a checkpoint, deletion still succeeds.
        let (_directory, mut api, _) = fixture();
        request(&mut api, json!({"op":"delete_vault","confirmed":true}));
    }
    /// Installs a recovery copy of the fixture's vault named `prefix`, the
    /// vault identity `id` and a dash, with a sync checkpoint.
    fn install_copy(directory: &Path, name: &str, prefix: &str, id: &str) -> PathBuf {
        let copy = crate::cloud::install_download(
            directory,
            &format!("{prefix}{id}-"),
            "https://sync.example.com",
            id,
            None,
            fs::read(directory.join(name)).unwrap(),
            true,
        )
        .unwrap();
        directory.join(copy)
    }

    /// The copies sync and conflict resolution keep (each opens with the
    /// credentials of its side) are recovery copies too: counted and deleted
    /// with the rekey copies, with their checkpoints. They are attributed by
    /// name, so another vault's copy and an unnamed one are left alone.
    #[test]
    fn sync_recovery_copies_are_deleted_with_the_rekey_copies() {
        let (directory, mut api, name) = fixture();
        let id = name.trim_end_matches(".enc").to_owned();
        let install = |prefix: &str, id: &str| install_copy(directory.path(), &name, prefix, id);
        let local = install("recovery-local-", &id);
        let cloud = install("recovery-cloud-", &id);
        let applied = install("recovery-credentials-", &id);
        let other = install("recovery-local-", &"0".repeat(32));
        let unattributed = install("recovery-cloud-", "");
        // Attribution parses the whole name: prefix, identity, 32 hex digits.
        let malformed = directory
            .path()
            .join(format!("recovery-local-{id}-not-a-copy.enc"));
        fs::copy(&local, &malformed).unwrap();
        let short = directory
            .path()
            .join(format!("recovery-local-{id}-abc123.enc"));
        fs::copy(&local, &short).unwrap();
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            3
        );
        let (reply, events) = persistence::with_trace(|| {
            request(
                &mut api,
                json!({"op":"delete_rekey_recovery","confirmed":true}),
            )
        });
        assert_eq!(reply["deleted"], 3);
        assert_eq!(events.last(), Some(&"sync directory"), "{events:?}");
        for copy in [&local, &cloud, &applied] {
            assert!(!copy.exists());
            assert!(crate::cloud::binding(copy).unwrap().is_none());
        }
        assert!(other.exists() && crate::cloud::binding(&other).unwrap().is_some());
        assert!(unattributed.exists() && malformed.exists() && short.exists());
        assert_eq!(
            request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
            0
        );
    }

    /// A deletion that crashes at any step leaves the copy listed until its
    /// manifest is gone, so the next deletion finds and finishes it: its
    /// name, not its checkpoint, says whose copy it is.
    #[test]
    fn a_cleanup_interrupted_at_any_step_leaves_the_copy_listed_for_a_retry() {
        let (directory, mut api, name) = fixture();
        let id = name.trim_end_matches(".enc").to_owned();
        let delete = json!({"op":"delete_rekey_recovery","confirmed":true}).to_string();
        for step in 0..4 {
            let copy = install_copy(directory.path(), &name, "recovery-credentials-", &id);
            let filename = copy.file_name().unwrap().to_str().unwrap().to_owned();
            // An unlocked copy also has transaction storage.
            let storage = directory.path().join(format!("{filename}.storage"));
            fs::create_dir(&storage).unwrap();
            fs::write(storage.join("log"), b"synthetic").unwrap();
            let crashed = crate::vault::with_cleanup_crash(step, || api.call(&delete));
            assert!(crashed.is_err(), "step {step}");
            let bound = crate::cloud::binding(&copy).unwrap().is_some();
            assert_eq!(bound, step == 0, "step {step}");
            assert_eq!(storage.exists(), step <= 1, "step {step}");
            assert_eq!(copy.exists(), step <= 2, "step {step}");
            let listed = usize::from(step <= 2);
            assert_eq!(
                request(&mut api, json!({"op":"rekey_recovery"}))["copies"],
                listed,
                "step {step}"
            );
            assert_eq!(
                request(&mut api, serde_json::from_str(&delete).unwrap())["deleted"],
                listed
            );
            assert!(!copy.exists() && !storage.exists(), "step {step}");
            assert!(
                crate::cloud::binding(&copy).unwrap().is_none(),
                "step {step}"
            );
        }
    }

    #[test]
    fn commands_from_an_earlier_session_are_refused_with_a_stable_code() {
        let (_directory, mut api, name) = fixture();
        add(&mut api, "Item", ItemKind::Login);
        let reply = crate::vault::mobile::envelope(Some(&api), Ok(json!({})));
        let earlier = reply["session"].as_str().unwrap().to_owned();
        let trash = |api: &mut MobileVault, session: &str| {
            api.call(
                &json!({"op":"vault","command":ServerCommand::Delete(Target::Id(1)),
                        "expected_session":session})
                .to_string(),
            )
        };
        request(&mut api, json!({"op":"lock"}));
        request(
            &mut api,
            json!({"op":"unlock","vault":name,"password":PASSWORD}),
        );
        let refused = trash(&mut api, &earlier).unwrap_err();
        let reply = crate::vault::mobile::envelope(Some(&api), Err(refused));
        assert_eq!(reply["code"], "changed");
        assert!(item(&mut api, 1).is_ok(), "the item was not trashed");
        let current = reply["session"].as_str().unwrap().to_owned();
        assert_ne!(current, earlier);
        trash(&mut api, &current).unwrap();
        request(&mut api, json!({"op":"lock"}));
        let locked = api.call(&json!({"op":"vault","command":ServerCommand::Trash}).to_string());
        let reply = crate::vault::mobile::envelope(Some(&api), locked);
        assert_eq!(
            (&reply["code"], &reply["session"]),
            (&json!("locked"), &Value::Null)
        );
        let wrong = keyed(
            &api,
            json!({"op":"unlock","vault":name,"password":"not-the-password"}),
        );
        assert_eq!(
            crate::vault::mobile::envelope(Some(&api), wrong)["code"],
            "wrong_key"
        );
    }

    #[test]
    fn typed_edit_history_trash_and_desktop_roundtrip_preserve_unrelated_data() {
        let (directory, mut api, name) = fixture();
        for kind in [
            ItemKind::Login,
            ItemKind::SecureNote,
            ItemKind::PaymentCard,
            ItemKind::Identity,
            ItemKind::Wifi,
            ItemKind::SoftwareLicense,
            ItemKind::SshKey,
            ItemKind::ApiSecret,
        ] {
            add(&mut api, &kind.to_string(), kind);
        }
        let entry = item(&mut api, 1).unwrap();
        assert_eq!(entry["fields"].as_array().unwrap().len(), 2);
        let revision = entry["revision"].as_u64().unwrap();
        vault_command_at(
            &mut api,
            ServerCommand::Update(change(1, "login", "new-secret")),
            revision,
        )
        .unwrap();
        // A stale draft cannot overwrite a newer item.
        assert!(
            vault_command_at(
                &mut api,
                ServerCommand::Update(change(1, "login", "stale-secret")),
                revision
            )
            .is_err()
        );
        assert_eq!(
            command(&mut api, ServerCommand::History(Target::Id(1)))["history"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        command(
            &mut api,
            ServerCommand::RestorePassword {
                target: Target::Id(1),
                revision: 1,
            },
        );
        assert_eq!(item(&mut api, 1).unwrap()["password"], "old-secret");
        delete(&mut api, 1).unwrap();
        assert_eq!(
            command(&mut api, ServerCommand::Trash)["trash"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        command(&mut api, ServerCommand::RestoreTrash(1));
        request(&mut api, json!({"op":"lock"}));
        let (_, desktop) = persistence::lookup_vault_in(
            directory.path(),
            &mut PasswordType::Password(PASSWORD.into()).into(),
            Some(&name),
        )
        .unwrap()
        .unwrap();
        assert_eq!(desktop.active_items().count(), 8);
        let restored = desktop.management_item(1, true).unwrap();
        assert_eq!(restored.urls.len(), 2);
        assert_eq!(restored.fields.len(), 2);
        assert!(restored.revision > revision);
    }
    #[test]
    fn app_requests_cannot_reach_lifecycle_clipboard_or_path_commands() {
        let (_directory, mut api, _) = fixture();
        add(&mut api, "Item", ItemKind::Login);
        for rejected in [
            ServerCommand::Kill,
            ServerCommand::Lock(true),
            ServerCommand::Export {
                path: "/tmp/export.json".into(),
                force: true,
            },
            ServerCommand::GetSecret(Target::Id(1)),
            ServerCommand::ManagementCopy { id: 1, timeout: 5 },
            ServerCommand::Totp(TotpCommand::Show {
                target: Target::Id(1),
                copy_timeout: Some(5),
            }),
        ] {
            assert!(vault_command(&mut api, rejected).is_err());
        }
        let mut copying = TypedEntry {
            entry: crate::types::PasswordEntry {
                name: "Copied".into(),
                username: None,
                password: "secret".into(),
                url: None,
                notes: None,
                copy: true,
            },
            kind: ItemKind::Login,
            additional_urls: vec![],
            custom_fields: vec![],
            tags: vec![],
            favorite: false,
        };
        assert!(
            vault_command(
                &mut api,
                ServerCommand::Add {
                    entry: copying,
                    copy_timeout: 0,
                    check_strength: false,
                }
            )
            .is_err()
        );
        copying = TypedEntry {
            entry: crate::types::PasswordEntry {
                name: "Copied".into(),
                username: None,
                password: "secret".into(),
                url: None,
                notes: None,
                copy: false,
            },
            kind: ItemKind::Login,
            additional_urls: vec![],
            custom_fields: vec![],
            tags: vec![],
            favorite: false,
        };
        assert!(
            vault_command(
                &mut api,
                ServerCommand::Add {
                    entry: copying,
                    copy_timeout: 10,
                    check_strength: false,
                }
            )
            .is_err()
        );
        assert_eq!(list(&mut api).unwrap()["total"], 1);
        // Malformed requests fail without echoing their values.
        let error = api
            .call(r#"{"op":"unlock","vault":"x.enc","password":7,"synthetic-secret":"value"}"#)
            .unwrap_err();
        assert!(!error.contains("synthetic-secret") && !error.contains("value"));
    }
    #[test]
    fn portable_import_review_rejects_changed_files_policies_revisions_and_locked_calls() {
        let (_directory, mut api, _) = fixture();
        add(&mut api, "Source", ItemKind::ApiSecret);
        let export = request(
            &mut api,
            json!({"op":"export_items","confirmed":true,"format":"json"}),
        )["data"]
            .as_str()
            .unwrap()
            .to_owned();
        let import = |preview: bool, conflicts: &str, token: &Value| json!({"op":"import_items","preview":preview,"conflicts":conflicts,"data":export,"review_token":token});
        assert!(
            api.call(&import(false, "skip", &Value::Null).to_string())
                .is_err()
        );
        let preview = request(&mut api, import(true, "keep-both", &Value::Null));
        assert_eq!(list(&mut api).unwrap()["total"], 1);
        assert!(
            api.call(&import(false, "replace", &preview["review_token"]).to_string())
                .is_err()
        );
        let preview = request(&mut api, import(true, "keep-both", &Value::Null));
        request(
            &mut api,
            import(false, "keep-both", &preview["review_token"]),
        );
        assert_eq!(list(&mut api).unwrap()["total"], 2);
        // History retention decides which imported revisions are kept, so
        // changing it after the preview needs a new preview.
        let preview = request(&mut api, import(true, "keep-both", &Value::Null));
        api.state().settings.history_limit = 0;
        assert_eq!(
            api.call(&import(false, "keep-both", &preview["review_token"]).to_string())
                .unwrap_err(),
            crate::vault::import::REVIEW_CHANGED
        );
        api.state().settings.history_limit = MobileSettings::default().history_limit;
        let preview = request(&mut api, import(true, "replace", &Value::Null));
        add(&mut api, "Another", ItemKind::Login);
        assert!(
            api.call(&import(false, "replace", &preview["review_token"]).to_string())
                .is_err()
        );
        request(&mut api, json!({"op":"lock"}));
        assert!(
            api.call(&json!({"op":"export_items","confirmed":true}).to_string())
                .is_err()
        );
        assert!(keyed(&api, json!({"op":"rekey","password":PASSWORD})).is_err());
        for locked in [
            ServerCommand::Trash,
            ServerCommand::History(Target::Id(1)),
            ServerCommand::List(SearchFilter::default()),
            ServerCommand::Audit(AuditOptions::default()),
            ServerCommand::AuthenticatorData(Target::Id(1)),
        ] {
            assert!(vault_command(&mut api, locked).is_err());
        }
    }
    #[test]
    fn purging_trash_needs_confirmation_and_unchanged_saves_succeed() {
        let (_directory, mut api, _) = fixture();
        let id = add(&mut api, "Unchanged", ItemKind::Login);
        let detail = item(&mut api, id).unwrap();
        let unchanged = |name: &str| {
            ServerCommand::Update(TypedUpdate::from(EntryUpdate {
                target: Target::Id(id),
                update: EntryChanges {
                    name: Some(name.into()),
                    ..Default::default()
                },
                password: None,
            }))
        };
        let name = detail["name"].as_str().unwrap().to_owned();
        assert_eq!(command(&mut api, unchanged(&name))["changed"], false);
        delete(&mut api, id).unwrap();
        assert!(
            vault_command(&mut api, unchanged(&name)).is_err(),
            "a trashed item is not found"
        );
        assert!(vault_command(&mut api, ServerCommand::PurgeTrash(None)).is_err());
        assert_eq!(
            command(&mut api, ServerCommand::Trash)["trash"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        confirmed_command(&mut api, ServerCommand::PurgeTrash(None)).unwrap();
        assert!(
            command(&mut api, ServerCommand::Trash)["trash"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn encrypted_backup_restore_and_keyfile_rekey_survive_process_restart() {
        let (directory, mut api, name) = fixture();
        let id = add(&mut api, "Backup", ItemKind::Login);
        command(
            &mut api,
            ServerCommand::Totp(TotpCommand::Set {
                target: Target::Id(id),
                configuration:
                    "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0".into(),
            }),
        );
        assert_eq!(
            item(&mut api, id).unwrap()["otp_mode"],
            "Hotp",
            "the mode is readable without consuming a code"
        );
        let next = || ServerCommand::AuthenticatorData(Target::Id(id));
        assert!(
            vault_command(&mut api, next()).is_err(),
            "HOTP advances its counter only when confirmed"
        );
        assert_eq!(
            confirmed_command(&mut api, next()).unwrap()["code"],
            "755224"
        );
        delete(&mut api, id).unwrap();
        let encrypted =
            request(&mut api, json!({"op":"backup_create","password":PASSWORD}))["data"]
                .as_str()
                .unwrap()
                .to_owned();
        assert!(
            !String::from_utf8_lossy(&passkey::decode(&encrypted).unwrap()).contains("old-secret")
        );
        let restored = request(
            &mut api,
            json!({"op":"restore_backup","password":PASSWORD,"data":encrypted}),
        )["vault"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(restored, name);
        request(
            &mut api,
            json!({"op":"unlock","vault":restored,"password":PASSWORD}),
        );
        command(&mut api, ServerCommand::RestoreTrash(id));
        assert_eq!(
            confirmed_command(&mut api, next()).unwrap()["code"],
            "287082"
        );
        let key = request(&mut api, json!({"op":"new_key_file"}))["data"]
            .as_str()
            .unwrap()
            .to_owned();
        request(&mut api, json!({"op":"rekey","key_file":key}));
        assert!(
            !request(&mut api, json!({"op":"status"}))["unlocked"]
                .as_bool()
                .unwrap()
        );
        assert!(
            keyed(
                &api,
                json!({"op":"unlock","vault":restored,"password":PASSWORD})
            )
            .is_err()
        );
        drop(api);
        let mut reopened = MobileVault::new(directory.path().to_owned()).unwrap();
        request(
            &mut reopened,
            json!({"op":"unlock","vault":restored,"key_file":key}),
        );
        assert_eq!(
            item(&mut reopened, id).unwrap()["fields"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(directory.path().read_dir().unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("rekey-recovery-")
        }));
        let created = request(&mut reopened, json!({"op":"create_key","key_file":key}))["vault"]
            .as_str()
            .unwrap()
            .to_owned();
        request(&mut reopened, json!({"op":"lock"}));
        request(
            &mut reopened,
            json!({"op":"unlock","vault":created,"key_file":key}),
        );
    }
    #[test]
    fn item_profiles_are_available_while_locked() {
        let (_directory, mut api, _) = fixture();
        request(&mut api, json!({"op":"lock"}));
        let profiles = request(&mut api, json!({"op":"item_profiles"}));
        assert_eq!(profiles, crate::item_profile::profiles_json());
        assert_eq!(profiles[0]["kind"], "login");
    }
    #[test]
    fn generation_search_audit_and_settings_use_shared_policies() {
        let (directory, mut api, _) = fixture();
        add(&mut api, "Account", ItemKind::Login);
        add(&mut api, "Notes", ItemKind::SecureNote);
        let generated = request(
            &mut api,
            json!({"op":"generate","length":35,"uppercase":false,"lowercase":false,"digits":true,"symbols_enabled":false}),
        );
        let value = generated["password"].as_str().unwrap();
        assert_eq!(value.len(), 35);
        assert!(value.bytes().all(|b| b.is_ascii_digit()));
        let phrase = request(
            &mut api,
            json!({"op":"generate","passphrase":true,"words":7,"separator":"."}),
        );
        assert_eq!(phrase["password"].as_str().unwrap().split('.').count(), 7);
        assert!(api.call(r#"{"op":"generate","length":256}"#).is_err());
        let mut filter = SearchFilter::default();
        filter.list.kind = Some(ItemKind::SecureNote);
        filter.list.sort = SortField::Name;
        assert_eq!(command(&mut api, ServerCommand::List(filter))["total"], 1);
        let audit = command(
            &mut api,
            ServerCommand::Audit(AuditOptions {
                require_totp: true,
                ..Default::default()
            }),
        );
        assert_eq!(audit["missing_totp"].as_array().unwrap().len(), 1);
        let mut settings = request(&mut api, json!({"op":"settings_get"}));
        settings["history_limit"] = json!(3);
        settings["unlock_seconds"] = json!(60);
        request(&mut api, json!({"op":"settings_save","settings":settings}));
        drop(api);
        let mut api = MobileVault::new(directory.path().to_owned()).unwrap();
        assert_eq!(
            request(&mut api, json!({"op":"settings_get"}))["history_limit"],
            3
        );
        let mut bad = settings;
        bad["unlock_seconds"] = json!(0);
        assert!(
            api.call(&json!({"op":"settings_save","settings":bad}).to_string())
                .is_err()
        );
    }
    #[test]
    fn recovery_rejects_tampering_wrong_keys_and_reserved_passkey_fields() {
        let (_directory, mut api, _) = fixture();
        add(&mut api, "Safe", ItemKind::Login);
        let mut forged = change(1, "Safe", "old-secret");
        forged.set_fields = vec![field(passkey::FIELD, "private-key", true)];
        assert!(vault_command(&mut api, ServerCommand::Update(forged)).is_err());
        let data = request(&mut api, json!({"op":"backup_create","password":PASSWORD}))["data"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            keyed(
                &api,
                json!({"op":"restore_backup","password":"wrong","data":data})
            )
            .is_err()
        );
        let mut bytes = passkey::decode(&data).unwrap();
        let end = bytes.len() - 1;
        bytes[end] ^= 1;
        assert!(
            keyed(
                &api,
                json!({"op":"restore_backup","password":PASSWORD,"data":passkey::encode(&bytes)})
            )
            .is_err()
        );
        assert_eq!(list(&mut api).unwrap()["total"], 1);
    }
}
