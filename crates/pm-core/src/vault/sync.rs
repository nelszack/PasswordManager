//! Applying cloud snapshots stays on the vault owner's queue.
use super::*;

/// Start of the error returned for a cloud snapshot that is not newer than
/// the local vault. The full message points the user to a conflict review;
/// no host matches on this prefix.
pub(crate) const ROLLBACK_PREFIX: &str = "Cloud copy is not newer than this vault";
/// A cloud copy whose data key this session does not hold: the data key was
/// rotated (or the vault re-created) on another device.
pub(crate) const ROTATED_ELSEWHERE: &str = "Cannot decrypt cloud update with this session's data \
key; it may have been rotated on another device. Download a comparison copy and unlock it with \
its current credentials; local vault preserved.";

/// Constructed only from authenticated remote data or this vault's validated merge.
pub(crate) struct PreparedCloud {
    pub(super) data: VaultData,
    pub(super) bytes: Vec<u8>,
    pub(super) credentials: VaultCredentials,
}

/// Start of the error for a cloud copy whose key block loses to this
/// vault's ([`KeyChoice`]): an older credential generation (a replayed or
/// withheld copy), or the losing side of concurrent credential changes. No
/// host matches on it.
pub(crate) const OLDER_CREDENTIALS: &str = "Cloud copy carries older credentials than this vault";

/// How the session (`local`) and an opened cloud copy's credentials
/// (`cloud`, the same data key with the cloud key block adopted) choose a
/// key block.
pub(crate) fn key_choice(
    local: &VaultCredentials,
    cloud: &VaultCredentials,
) -> Result<KeyChoice, String> {
    match (key_block(local), key_block(cloud)) {
        (Some(local), Some(cloud)) => Ok(KeyChoice::between(&local, &cloud)),
        _ => Err("an unlocked session is required".into()),
    }
}

/// Applying a cloud copy replaces this vault's state with it, including its
/// key block, so the cloud key block must win: a lower credential
/// generation, or the losing side of a concurrent change, is refused (a
/// conflict review keeps the local credentials instead).
pub(super) fn check_cloud_key(
    local: &VaultCredentials,
    cloud: &VaultCredentials,
) -> Result<KeyChoice, String> {
    let choice = key_choice(local, cloud)?;
    if let KeyChoice::Local { .. } = choice {
        let generation = |credentials| key_block(credentials).map_or(0, |b| b.generation());
        return Err(format!(
            "{OLDER_CREDENTIALS} (credential generation {}, local generation {}); it may be \
             a restored or withheld copy, or the other side of a concurrent password change. \
             Local vault preserved; review conflicts to keep this device's credentials.",
            generation(cloud),
            generation(local),
        ));
    }
    Ok(choice)
}

/// Server versions are random, so only the authenticated revision orders
/// snapshots. Every legitimate change (edit, merge, rekey) advances it; an
/// older or sibling snapshot is a restored or rolled-back server copy. An
/// equal revision is accepted only when its contents are equivalent (for
/// example, a re-encryption of the same state).
pub(super) fn check_fresh(local: &VaultData, data: &VaultData) -> Result<(), String> {
    if data.revision < local.revision
        || (data.revision == local.revision && !conflicts::equivalent(local, data))
    {
        return Err(format!(
            "{ROLLBACK_PREFIX} (cloud revision {}, local revision {}); the server may have \
             been restored or rolled back. Local vault preserved; review conflicts to choose \
             which values to keep.",
            data.revision, local.revision
        ));
    }
    Ok(())
}

/// This vault's state as cloud sync sees it ([`Vault::sync_state`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncState {
    /// Identifies the committed state: its identity, revision, next item
    /// ID, every item's revision and the key block ([`Vault::state_token`]).
    pub token: String,
    /// Hex cloud version (SHA-256) and size of the cached portable
    /// snapshot, when its authenticated cache record names this state (a
    /// downloaded copy, or one materialized since the last commit). Read
    /// from the record: nothing is hashed.
    pub cached: Option<(String, usize)>,
    /// Digest of the session's key block.
    pub key: Option<[u8; 32]>,
    /// The storage history of the committed state.
    pub history: Option<[u8; 32]>,
    /// The history storage last recorded as synchronized
    /// ([`Vault::mark_synced`]).
    pub synced: Option<[u8; 32]>,
    /// Which cloud version that is, when applying it recorded so.
    pub received: Option<Received>,
}

impl Vault {
    /// Where cloud sync keeps this vault's portable snapshot; its sync
    /// checkpoint and base sit beside it. Only the location: the file may be
    /// stale, empty or absent ([`Self::sync_snapshot`] reads it).
    pub fn sync_path(&self) -> Result<std::path::PathBuf, String> {
        self.store
            .snapshot_file()
            .map_err(|error| error.to_string())
    }
    /// The file every commit of this vault replaces, so its identity and
    /// times change with each commit (a watcher stamps it without reading).
    pub fn committed_file(&self) -> Result<std::path::PathBuf, String> {
        self.store
            .manifest_file()
            .map_err(|error| error.to_string())
    }
    /// The encrypted portable snapshot of the committed state that a full
    /// upload sends and recovery copies keep: transaction storage reads its
    /// cached copy once, or materializes one when the state changed since
    /// (docs/storage-log.md). It carries the vault's key block, so a
    /// credential change reaches other devices with the next full upload.
    pub fn sync_snapshot(&self) -> Result<Vec<u8>, String> {
        self.sync_snapshot_versioned().map(|(bytes, _)| bytes)
    }
    /// [`Self::sync_snapshot`] and its hex cloud version (SHA-256), which
    /// reading or building it computes once.
    pub(crate) fn sync_snapshot_versioned(&self) -> Result<(Vec<u8>, String), String> {
        self.store
            .snapshot_bytes(&self.data)
            .map(|(bytes, version)| (bytes, hex::encode(version)))
            .map_err(|error| error.to_string())
    }
    /// The storage history of the committed state, which a sync base
    /// records ([`Vault::mark_synced`]).
    pub(crate) fn sync_history(&self) -> Option<[u8; 32]> {
        self.store.history()
    }
    /// Records in storage that the state with `history` is synchronized,
    /// if the vault is that state or one of this session's later commits.
    /// The checkpoint names that history only once this returns `true`, and
    /// a later sync, like a delta from the sync base, takes the vault for a
    /// successor of the checkpoint only while storage still records it.
    pub(crate) fn mark_synced(&self, history: [u8; 32]) -> Result<bool, String> {
        self.mark_synced_beside(history, &[])
    }
    /// [`Self::mark_synced`], flushing `beside` (the checkpoint files that
    /// will name `history`) together with the manifest. `true` means they
    /// may be installed: they are flushed and the marker is durable.
    pub(crate) fn mark_synced_beside(
        &self,
        history: [u8; 32],
        beside: &[&std::fs::File],
    ) -> Result<bool, String> {
        self.store
            .mark_synced(&self.data, history, beside)
            .map_err(|error| error.to_string())
    }
    /// The [`Vault::state_token`] of the committed state.
    pub(crate) fn sync_token(&self) -> String {
        self.state_token()
    }
    /// What cloud sync compares to tell whether this vault changed since
    /// its checkpoint, without reading or materializing the snapshot.
    pub(crate) fn sync_state(&self) -> Result<SyncState, String> {
        let key = self.store.key_digest();
        let cached = self
            .store
            .cached_snapshot(&self.data)
            .map_err(|error| error.to_string())?;
        Ok(SyncState {
            token: self.state_token(),
            history: self.store.history(),
            synced: self.store.synced(),
            received: self.store.received(),
            cached: cached
                .and_then(|(version, len)| Some((hex::encode(version), len.try_into().ok()?))),
            key,
        })
    }
    #[cfg(test)]
    pub(crate) fn apply_cloud(
        &mut self,
        credentials: &mut VaultCredentials,
        bytes: &[u8],
    ) -> Result<(), String> {
        match self.apply_cloud_snapshot(credentials, bytes, None)? {
            None => Ok(()),
            Some(unconfirmed) => Err(unconfirmed),
        }
    }
    /// [`Vault::apply_cloud`] with its commit status: `Ok` whenever the
    /// snapshot replaced this vault, with the durability warning if any.
    pub(super) fn apply_cloud_snapshot(
        &mut self,
        credentials: &mut VaultCredentials,
        bytes: &[u8],
        received: Option<Received>,
    ) -> Result<Option<String>, String> {
        let mut key = credentials.clone();
        let plaintext = decrypt_file(&mut key, bytes).map_err(|_| ROTATED_ELSEWHERE)?;
        let data = persistence::decode_document(&plaintext).map_err(|e| e.to_string())?;
        if data.vault_id != self.vault_id() {
            return Err("Cloud update has the wrong encrypted vault identity".into());
        }
        check_fresh(&self.data, &data)?;
        check_cloud_key(credentials, &key)?;
        super::sync_delta::commit_status(self.persist_cloud_data(
            credentials,
            data,
            key,
            bytes,
            Some(received),
        ))
        .map_err(|error| error.to_string())
    }
    pub(crate) fn apply_prepared_cloud(
        &mut self,
        credentials: &mut VaultCredentials,
        prepared: PreparedCloud,
    ) -> Result<(), VaultError> {
        self.persist_cloud_data(
            credentials,
            prepared.data,
            prepared.credentials,
            &prepared.bytes,
            None,
        )
    }
    /// `applied` if `data` is the cloud's state, not a merge with it.
    pub(super) fn persist_cloud_data(
        &mut self,
        credentials: &mut VaultCredentials,
        mut data: VaultData,
        key: VaultCredentials,
        bytes: &[u8],
        applied: Option<Option<Received>>,
    ) -> Result<(), VaultError> {
        let mut candidate = key;
        let staging = self.store.adopt(data.items.values_mut(), &candidate)?;
        let result = self
            .store
            .replace(&self.data, &data, bytes, applied, &mut candidate);
        drop(staging);
        if result.as_ref().map_or_else(|e| e.committed(), |_| true) {
            // A snapshot replacement invalidates every prior Duo review, even
            // when the prepared merge retained an otherwise unchanged item.
            for item in data.items.values_mut() {
                if let Some(duo) = &mut item.duo {
                    duo.review_key.zeroize();
                }
            }
            self.data = data;
            self.metadata.duo_session.zeroize();
            *credentials = candidate;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_snapshots_must_advance_the_authenticated_revision() {
        let mut vault = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Current".into(),
                ..Default::default()
            }],
            None,
        );
        vault.data.revision = 5;
        let (directory, mut vault, mut credentials) =
            crate::vault::test::persist_fixture(vault, "rollback.enc");
        let path = directory.path().join("rollback.enc");
        let encrypt = |data: &VaultData, credentials: &VaultCredentials| {
            let plaintext = persistence::encode_document(data, None).unwrap();
            try_encrypt_file_in_place(&mut credentials.clone(), plaintext.to_vec()).unwrap()
        };
        let original_file = fs::read(&path).unwrap();
        let original = vault.data.clone();
        // An older snapshot, and a different snapshot claiming the same revision.
        let mut older = vault.data.clone();
        older.revision = 4;
        older.items.get_mut(&ItemId(1)).unwrap().entry.name = "Restored".into();
        let mut sibling = older.clone();
        sibling.revision = 5;
        for data in [&older, &sibling] {
            let bytes = encrypt(data, &credentials);
            let error = vault.apply_cloud(&mut credentials, &bytes).unwrap_err();
            assert!(error.starts_with(ROLLBACK_PREFIX), "{error}");
            assert_eq!(vault.data, original);
            assert_eq!(fs::read(&path).unwrap(), original_file);
        }
        // Re-encrypting the same state at the same revision is harmless.
        let same = encrypt(&vault.data, &credentials);
        vault.apply_cloud(&mut credentials, &same).unwrap();
        assert_eq!(vault.sync_snapshot().unwrap(), same);
        let mut newer = older;
        newer.revision = 6;
        let bytes = encrypt(&newer, &credentials);
        vault.apply_cloud(&mut credentials, &bytes).unwrap();
        assert_eq!(vault.data, newer);
    }

    #[test]
    fn prepared_merge_adopts_data_only_when_replacement_commits() {
        for fault in [0, 1, 2] {
            let mut vault = Vault::from_entries(
                vec![
                    VaultEntry {
                        id: 1,
                        name: "Local".into(),
                        password: "local-secret".into(),
                        ..Default::default()
                    },
                    VaultEntry {
                        id: 2,
                        name: "Unchanged".into(),
                        ..Default::default()
                    },
                ],
                None,
            );
            let duo_key = crate::duo::crypto::new_key().unwrap();
            vault.item_mut(2).unwrap().duo = Some(Box::new(DuoRecord {
                credentials: DuoCredentials {
                    host: "api-test.duosecurity.com".into(),
                    akey: "syntheticAccount".into(),
                    pkey: "syntheticDevice".into(),
                    private_key: crate::duo::crypto::private_pem(&duo_key)
                        .unwrap()
                        .to_string()
                        .into(),
                },
                review_key: Some([37; 32]),
            }));
            let (directory, mut vault, mut credentials) =
                crate::vault::test::persist_fixture(vault, "test.enc");
            let original = vault.data.clone();
            let original_file = fs::read(directory.path().join("test.enc")).unwrap();
            let mut remote = vault.clone();
            remote.item_mut(1).unwrap().entry.name = "Remote".into();
            let mut plaintext = persistence::encode_document(&remote.data, None).unwrap();
            let bytes = try_encrypt_file_in_place(
                &mut credentials.clone(),
                std::mem::take(&mut *plaintext),
            )
            .unwrap();
            let choices = vec![crate::cloud::Choice {
                id: 1,
                field: "name".into(),
                side: crate::cloud::Side::Remote,
            }];
            let prepared = vault.merge_cloud(&credentials, &bytes, &choices).unwrap();
            let mut expected = prepared.data.clone();
            assert!(
                expected.items[&ItemId(2)]
                    .duo
                    .as_ref()
                    .unwrap()
                    .review_key
                    .is_some()
            );
            expected
                .items
                .get_mut(&ItemId(2))
                .unwrap()
                .duo
                .as_mut()
                .unwrap()
                .review_key = None;
            let expected_file = prepared.bytes.clone();
            let result = persistence::with_write_fault(fault, || {
                vault.apply_prepared_cloud(&mut credentials, prepared)
            });
            if fault == 1 {
                assert!(!result.unwrap_err().committed());
                assert_eq!(vault.data, original);
                assert_eq!(
                    fs::read(directory.path().join("test.enc")).unwrap(),
                    original_file
                );
            } else {
                if fault == 2 {
                    assert!(result.unwrap_err().committed());
                } else {
                    result.unwrap();
                }
                assert_eq!(vault.data, expected);
                assert_ne!(
                    fs::read(directory.path().join("test.enc")).unwrap(),
                    original_file
                );
                assert_eq!(vault.sync_snapshot().unwrap(), expected_file);
                let decoded = decrypt_file(&mut credentials, &expected_file).unwrap();
                assert_eq!(persistence::decode_document(&decoded).unwrap(), expected);
            }
        }
    }
}

#[cfg(test)]
#[path = "sync_benchmarks.rs"]
mod sync_benchmarks;

/// The shared engine against a scripted peer that honors conditional requests.
#[cfg(test)]
pub(super) mod engine_tests {
    use super::*;
    use crate::cloud::{
        CloudClient, binding,
        engine::{self, Bind, Snapshot, Stuck, SyncHost},
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
    };

    /// A scripted sync server speaking sync protocol v2
    /// (docs/sync-deltas.md). Versions are the SHA-256 of each record; the
    /// log names them by commit number, as [`tag`] does, so tests read as
    /// "the second record". It answers one request at a time, so a full
    /// download is always fenced the way the real server fences it.
    #[derive(Default)]
    pub(in crate::vault) struct Remote {
        /// The anchor snapshot of the current chain.
        pub(in crate::vault) bytes: Vec<u8>,
        /// The commit number of the head record (0: no vault).
        pub(in crate::vault) version: u64,
        pub(in crate::vault) anchor: u64,
        pub(in crate::vault) deltas: Vec<(u64, Vec<u8>)>,
        /// Every committed record's version, by commit number.
        pub(in crate::vault) names: std::collections::HashMap<String, u64>,
        /// The vault's write key header value, set by the first upload.
        pub(in crate::vault) write_key: Option<String>,
        pub(in crate::vault) blobs: std::collections::BTreeMap<String, Vec<u8>>,
        pub(in crate::vault) log: Vec<String>,
        /// Request and response body bytes.
        pub(in crate::vault) up: usize,
        pub(in crate::vault) down: usize,
        /// Holds the next upload once its body arrived: signals the first
        /// channel, then answers only after the second one is signalled.
        pub(in crate::vault) hold:
            Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
        /// Unconditional downloads (no If-None-Match) still to refuse with 503.
        pub(in crate::vault) fail_downloads: usize,
        /// Committed uploads still to answer with a dropped connection (a
        /// reply lost after the commit).
        pub(in crate::vault) drop_replies: usize,
        /// Uploads still to refuse with 503.
        pub(in crate::vault) fail_uploads: usize,
        /// Refuses every blob as over the vault's attachment storage (409).
        pub(in crate::vault) blobs_full: bool,
    }
    impl Remote {
        /// The version (content digest) of the head record.
        pub(in crate::vault) fn head(&self) -> Option<String> {
            (self.version > 0).then(|| {
                crate::cloud::version(self.deltas.last().map_or(&self.bytes, |(_, bytes)| bytes))
            })
        }
        /// The version of commit `number`.
        pub(in crate::vault) fn hash(&self, number: u64) -> String {
            self.names
                .iter()
                .find_map(|(hash, n)| (*n == number).then(|| hash.clone()))
                .expect("a committed record")
        }
        /// The commit number of `hash`, preferring the records served now.
        fn number(&self, hash: &str) -> Option<u64> {
            let current = std::iter::once((self.anchor, &self.bytes))
                .chain(self.deltas.iter().map(|(n, bytes)| (*n, bytes)))
                .find(|(_, bytes)| crate::cloud::version(bytes) == hash);
            current
                .map(|(n, _)| n)
                .or_else(|| self.names.get(hash).copied())
        }
        /// Records `bytes` as commit `number`.
        pub(in crate::vault) fn commit(&mut self, number: u64, bytes: &[u8]) -> String {
            let hash = crate::cloud::version(bytes);
            self.names.entry(hash.clone()).or_insert(number);
            hash
        }
        /// A header value with versions written as [`tag`]s.
        fn label(&self, value: &str) -> String {
            match value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .and_then(|v| self.number(v))
            {
                Some(number) => tag(number),
                None => value.to_owned(),
            }
        }
    }
    /// How the log writes the version of commit `number`.
    pub(in crate::vault) fn tag(number: u64) -> String {
        format!("\"v{number}\"")
    }
    fn chain_body(records: &[(u8, &[u8])]) -> Vec<u8> {
        let mut body = b"PMC2".to_vec();
        for (kind, bytes) in records {
            body.push(*kind);
            body.extend(crate::cloud::version_of(bytes));
            body.extend((bytes.len() as u64).to_be_bytes());
            body.extend_from_slice(bytes);
        }
        body
    }
    pub(in crate::vault) fn serve(remote: Arc<Mutex<Remote>>) -> String {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in socket.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                    head.push(byte[0]);
                }
                // A connection closed before a whole request (a client's
                // spare or abandoned connection) is skipped, not a failure
                // of the scripted server.
                if !head.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let head = String::from_utf8(head).unwrap().to_lowercase();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                        .map(str::to_owned)
                };
                let length = header("content-length").map_or(0, |v| v.parse().unwrap());
                let mut body = vec![0; length];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let mut words = head.split_whitespace();
                let method = words.next().unwrap().to_uppercase();
                let target = words.next().unwrap().to_owned();
                let delta = target.ends_with("/delta");
                let blob = target.rsplit_once("/blobs/").map(|(_, id)| id.to_owned());
                let blob_request = blob.is_some();
                let hold = (method == "PUT")
                    .then(|| remote.lock().unwrap().hold.take())
                    .flatten();
                if let Some((arrived, release)) = hold {
                    let _ = arrived.send(());
                    let _ = release.recv();
                }
                let mut remote = remote.lock().unwrap();
                remote.up += body.len();
                let current = remote.head().map(|v| format!("\"{v}\""));
                let condition = header("if-match")
                    .map(|v| format!(" if-match {}", remote.label(&v)))
                    .or_else(|| {
                        header("if-none-match")
                            .map(|v| format!(" if-none-match {}", remote.label(&v)))
                    })
                    .unwrap_or_default();
                let kind = match (&blob, delta) {
                    (Some(_), _) => " blob",
                    (None, true) => " delta",
                    _ => "",
                };
                let wait = if header("prefer").is_some() {
                    " wait"
                } else {
                    ""
                };
                remote.log.push(format!("{method}{kind}{wait}{condition}"));
                let key = header("pm-write-key");
                let key_refused =
                    key.is_none() || (remote.write_key.is_some() && remote.write_key != key);
                let (code, response) = match method.as_str() {
                    "PUT" if remote.fail_uploads > 0 => {
                        remote.fail_uploads -= 1;
                        (503, vec![])
                    }
                    "PUT" if blob.is_some() => {
                        if key_refused {
                            (403, vec![])
                        } else if remote.blobs_full {
                            (409, vec![])
                        } else {
                            remote.blobs.insert(blob.unwrap(), body);
                            (204, vec![])
                        }
                    }
                    "GET"
                        if remote.fail_downloads > 0
                            && blob.is_none()
                            && header("if-none-match").is_none() =>
                    {
                        remote.fail_downloads -= 1;
                        (503, vec![])
                    }
                    "GET" if blob.is_some() => match remote.blobs.get(&blob.unwrap()) {
                        Some(bytes) => (200, bytes.clone()),
                        None => (404, vec![]),
                    },
                    "PUT" if delta => {
                        let missing: Vec<String> = crate::vault::declared_blobs(&[body.clone()])
                            .iter()
                            .map(hex::encode)
                            .filter(|id| !remote.blobs.contains_key(id))
                            .collect();
                        if current.is_none() || header("if-match") != current {
                            (412, vec![])
                        } else if key_refused {
                            (403, vec![])
                        } else if !missing.is_empty() {
                            let list = serde_json::json!({ "missing": missing });
                            (424, list.to_string().into_bytes())
                        } else {
                            remote.version += 1;
                            let number = remote.version;
                            let version = remote.commit(number, &body);
                            remote.deltas.push((number, body));
                            (200, format!("{{\"version\":\"{version}\"}}").into_bytes())
                        }
                    }
                    "HEAD" | "GET" if current.is_none() => (404, vec![]),
                    "GET" if header("if-none-match") == current => (304, vec![]),
                    "GET" if header("pm-sync-accept").as_deref() == Some("sync-v2") => {
                        let since = header("if-none-match").map(|v| v.trim_matches('"').to_owned());
                        let anchor = crate::cloud::version(&remote.bytes);
                        let start = if since.as_deref() == Some(anchor.as_str()) {
                            Some(0)
                        } else {
                            remote
                                .deltas
                                .iter()
                                .position(|(_, bytes)| {
                                    since.as_deref() == Some(crate::cloud::version(bytes).as_str())
                                })
                                .map(|i| i + 1)
                        };
                        let mut records: Vec<(u8, &[u8])> = Vec::new();
                        if start.is_none() {
                            records.push((1, &remote.bytes));
                        }
                        for (_, bytes) in &remote.deltas[start.unwrap_or(0)..] {
                            records.push((2, bytes));
                        }
                        (200, chain_body(&records))
                    }
                    "GET" => (400, vec![]),
                    "HEAD" => (200, remote.bytes.clone()),
                    "PUT" => {
                        let allowed = match &current {
                            None => header("if-none-match").as_deref() == Some("*"),
                            Some(_) => header("if-match") == current,
                        };
                        let replace = header("pm-new-write-key");
                        if !allowed {
                            (412, vec![])
                        } else if key_refused || (current.is_none() && replace.is_some()) {
                            (if key.is_none() { 400 } else { 403 }, vec![])
                        } else {
                            remote.write_key = replace.or(key);
                            remote.version += 1;
                            let number = remote.version;
                            let version = remote.commit(number, &body);
                            remote.bytes = body;
                            remote.anchor = number;
                            remote.deltas.clear();
                            (200, format!("{{\"version\":\"{version}\"}}").into_bytes())
                        }
                    }
                    _ => (405, vec![]),
                };
                if method != "HEAD" {
                    remote.down += response.len();
                }
                if method == "PUT" && !blob_request && code == 200 && remote.drop_replies > 0 {
                    remote.drop_replies -= 1;
                    continue;
                }
                let etag = remote
                    .head()
                    .map_or_else(String::new, |version| format!("ETag: \"{version}\"\r\n"));
                // As the server names the installed key (PM-Write-Key-Id).
                let installed = remote
                    .write_key
                    .as_deref()
                    .and_then(|key| <[u8; 32]>::try_from(hex::decode(key).ok()?).ok())
                    .map_or_else(String::new, |key| {
                        format!("PM-Write-Key-Id: {}\r\n", crate::vault::write_key_id(&key))
                    });
                let reply = format!(
                    "HTTP/1.1 {code} Reply\r\nConnection: close\r\nContent-Length: {}\r\n{etag}{installed}\r\n",
                    response.len(),
                );
                let _ = stream.write_all(reply.as_bytes());
                if method != "HEAD" {
                    let _ = stream.write_all(&response);
                }
            }
        });
        url
    }

    type Before = Box<dyn FnOnce(&mut Vault, &mut VaultCredentials)>;
    thread_local! {
        static BEFORE_SESSION: std::cell::RefCell<Option<Before>> =
            const { std::cell::RefCell::new(None) };
    }
    /// Runs `step` on the vault just before the engine's next access to the
    /// session (on this thread, which runs the test's sync).
    pub(in crate::vault) fn before_next_session(
        step: impl FnOnce(&mut Vault, &mut VaultCredentials) + 'static,
    ) {
        BEFORE_SESSION.set(Some(Box::new(step)));
    }

    pub(in crate::vault) struct Host {
        pub(in crate::vault) url: String,
        pub(in crate::vault) vault: Mutex<(Vault, VaultCredentials)>,
    }
    impl crate::operations::VaultHost for Host {
        fn with_session<T: Send + 'static>(
            &self,
            _: Option<String>,
            apply: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, VaultError>
            + Send
            + 'static,
        ) -> impl std::future::Future<Output = Result<Result<T, VaultError>, String>> + Send
        {
            let mut guard = self.vault.lock().unwrap();
            let (vault, credentials) = &mut *guard;
            if let Some(before) = BEFORE_SESSION.take() {
                before(vault, credentials);
            }
            let result = apply(vault, credentials);
            async move { Ok(result) }
        }
        fn staleness(&self, _: Option<String>, _: Option<u64>) -> crate::operations::Stale {
            std::sync::Arc::new(|| false)
        }
        fn blocking<T: Send + 'static>(
            &self,
            work: impl FnOnce() -> T + Send + 'static,
        ) -> crate::operations::Blocking<T> {
            let result = work();
            Box::pin(async move { Some(result) })
        }
    }
    impl SyncHost for Host {
        fn client(&self) -> impl std::future::Future<Output = Result<CloudClient, String>> + Send {
            let client = CloudClient::with_token(&self.url, Zeroizing::new("1".repeat(64)));
            async move { client }
        }
        fn snapshot(&self) -> impl std::future::Future<Output = Result<Snapshot, String>> + Send {
            let guard = self.vault.lock().unwrap();
            let snapshot = Snapshot::of(&guard.0, "session".into());
            async move { snapshot }
        }
        /// The vault's own directory, as on a real device, so each test
        /// device sees only its own recovery copies.
        fn directory(&self) -> std::path::PathBuf {
            let guard = self.vault.lock().unwrap();
            guard
                .0
                .sync_path()
                .ok()
                .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
                .unwrap_or_else(std::env::temp_dir)
        }
    }

    pub(in crate::vault) fn encrypt(data: &VaultData, credentials: &VaultCredentials) -> Vec<u8> {
        let plaintext = persistence::encode_document(data, None).unwrap();
        try_encrypt_file_in_place(&mut credentials.clone(), plaintext.to_vec()).unwrap()
    }
    /// Another device publishes `bytes` as the next cloud version.
    pub(in crate::vault) fn publish(remote: &Mutex<Remote>, bytes: Vec<u8>) -> String {
        let mut remote = remote.lock().unwrap();
        remote.version += 1;
        let number = remote.version;
        let version = remote.commit(number, &bytes);
        remote.bytes = bytes;
        remote.anchor = number;
        remote.deltas.clear();
        version
    }
    pub(in crate::vault) fn requests(remote: &Mutex<Remote>) -> Vec<String> {
        std::mem::take(&mut remote.lock().unwrap().log)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_conditional_request_per_sync_and_rollback_needs_review() {
        let vault = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Original".into(),
                ..Default::default()
            }],
            None,
        );
        let (_directory, vault, credentials) =
            crate::vault::test::persist_fixture(vault, "engine.enc");
        let remote = Arc::new(Mutex::new(Remote::default()));
        let host = Host {
            url: serve(remote.clone()),
            vault: Mutex::new((vault, credentials.clone())),
        };
        engine::sync(&host, None, Bind::Enable).await.unwrap();
        assert_eq!(requests(&remote), ["PUT if-none-match *"]);
        // Nothing changed locally: a conditional download answered 304.
        assert_eq!(
            engine::sync(&host, None, Bind::Existing).await.unwrap(),
            "Vault is up to date"
        );
        assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);

        // A newer cloud snapshot arrives with its version in the same response.
        let mut newer = host.vault.lock().unwrap().0.data.clone();
        newer.revision += 1;
        newer.items.get_mut(&ItemId(1)).unwrap().entry.name = "Cloud edit".into();
        publish(&remote, encrypt(&newer, &credentials));
        engine::sync(&host, None, Bind::Existing).await.unwrap();
        assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
        assert_eq!(host.vault.lock().unwrap().0.data, newer);

        // A replayed older snapshot is not applied and is reported as stuck.
        let path = host.vault.lock().unwrap().0.sync_path().unwrap();
        let local_state = host.vault.lock().unwrap().0.sync_token();
        let mut older = newer.clone();
        older.revision -= 1;
        let version = publish(&remote, encrypt(&older, &credentials));
        let error = engine::sync_checked(&host, None, Bind::Existing)
            .await
            .unwrap_err();
        assert!(
            error.message.starts_with(ROLLBACK_PREFIX),
            "{}",
            error.message
        );
        let stuck = error.stuck.expect("rollback waits for a change");
        assert_eq!(
            stuck,
            Stuck {
                remote: Some(version),
                local: local_state.clone(),
            }
        );
        assert_eq!(host.vault.lock().unwrap().0.data, newer);
        assert_eq!(host.vault.lock().unwrap().0.sync_token(), local_state);
        requests(&remote);
        assert!(engine::still_stuck(&host, &stuck).await.unwrap());
        assert_eq!(requests(&remote), ["HEAD"], "no full download while stuck");

        // Local and cloud both change: one rejected upload (a delta from the
        // base the download sealed), one comparison download.
        {
            let mut guard = host.vault.lock().unwrap();
            let (vault, credentials) = &mut *guard;
            assert!(vault.delete_entry(Target::Id(1), credentials).unwrap());
        }
        assert!(!engine::still_stuck(&host, &stuck).await.unwrap());
        requests(&remote);
        let error = engine::sync_checked(&host, None, Bind::Existing)
            .await
            .unwrap_err();
        assert!(error.message.contains("conflict"), "{}", error.message);
        assert!(error.stuck.is_some());
        assert_eq!(
            requests(&remote),
            [format!("PUT delta if-match {}", tag(2)), "GET".to_owned()]
        );
        assert_eq!(
            binding(&path).unwrap().unwrap().version,
            Some(remote.lock().unwrap().hash(2))
        );
    }

    /// The engine syncs transaction storage through its materialized
    /// snapshot: upload, download/apply, then a local edit uploads again.
    #[tokio::test(flavor = "multi_thread")]
    async fn transaction_storage_syncs_through_the_engine() {
        let vault = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Original".into(),
                ..Default::default()
            }],
            None,
        );
        let (directory, vault, credentials) =
            crate::vault::test::persist_fixture(vault, "engine.enc");
        let remote = Arc::new(Mutex::new(Remote::default()));
        let host = Host {
            url: serve(remote.clone()),
            vault: Mutex::new((vault, credentials.clone())),
        };
        engine::sync(&host, None, Bind::Enable).await.unwrap();
        assert_eq!(requests(&remote), ["PUT if-none-match *"]);
        assert!(directory.path().join("engine.sync.json").is_file());
        assert_eq!(
            engine::sync(&host, None, Bind::Existing).await.unwrap(),
            "Vault is up to date"
        );
        requests(&remote);

        let mut newer = host.vault.lock().unwrap().0.data.clone();
        newer.revision += 1;
        newer.items.get_mut(&ItemId(1)).unwrap().entry.name = "Cloud edit".into();
        publish(&remote, encrypt(&newer, &credentials));
        engine::sync(&host, None, Bind::Existing).await.unwrap();
        assert_eq!(host.vault.lock().unwrap().0.data, newer);
        let (_, reopened) = persistence::lookup_vault_in(
            directory.path(),
            &mut credentials.clone(),
            Some("engine.enc"),
        )
        .unwrap()
        .unwrap();
        assert!(reopened.uses_transaction_storage());
        assert_eq!(reopened.data, newer);
        assert_eq!(
            engine::sync(&host, None, Bind::Existing).await.unwrap(),
            "Vault is up to date",
            "the applied cloud bytes are the cached snapshot"
        );
        requests(&remote);

        {
            let mut guard = host.vault.lock().unwrap();
            let (vault, credentials) = &mut *guard;
            assert!(vault.delete_entry(Target::Id(1), credentials).unwrap());
        }
        engine::sync(&host, None, Bind::Existing).await.unwrap();
        // Even a one-item vault's snapshot is padded to 64 KiB, so its
        // change travels as a delta (docs/sync-deltas.md).
        assert_eq!(
            requests(&remote),
            [format!("PUT delta if-match {}", tag(2))]
        );
        let (anchor, deltas) = {
            let remote = remote.lock().unwrap();
            let deltas: Vec<_> = remote.deltas.iter().map(|(_, d)| d.clone()).collect();
            (remote.bytes.clone(), deltas)
        };
        let guard = host.vault.lock().unwrap();
        let cloud = guard
            .0
            .materialize_cloud(&guard.1, &anchor, &deltas, &[])
            .unwrap();
        let mut key = credentials.clone();
        let data = persistence::decode_document(&decrypt_file(&mut key, &cloud).unwrap()).unwrap();
        assert_eq!(data, guard.0.data);
    }
}
