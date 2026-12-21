use super::*;
use crate::cloud::engine::{self, Bind};
use crate::vault::sync::engine_tests::{Host, Remote, before_next_session, requests, serve, tag};
use std::sync::{Arc, Mutex};

fn entries(count: usize) -> Vec<VaultEntry> {
    (1..=count)
        .map(|id| VaultEntry {
            id,
            name: format!("Item {id}"),
            username: Some(format!("user{id}@example.com")),
            password: format!("secret-{id}").into(),
            url: Some(format!("https://site{id}.example")),
            ..Default::default()
        })
        .collect()
}

fn rename(host: &Host, id: usize, name: &str) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    assert!(
        vault
            .update_entry_with_limit(
                crate::types::EntryUpdate {
                    target: Target::Id(id),
                    update: crate::types::EntryChanges {
                        name: Some(name.into()),
                        ..Default::default()
                    },
                    password: None,
                },
                credentials,
                0,
            )
            .unwrap()
    );
}

fn data(host: &Host) -> VaultData {
    host.vault.lock().unwrap().0.data.clone()
}

fn path(host: &Host) -> std::path::PathBuf {
    host.vault.lock().unwrap().0.sync_path().unwrap()
}

/// A second device: a copy of `host`'s vault file and checkpoint (no sync
/// base), opened in its own directory.
fn second_device(host: &Host, remote_url: &str) -> (tempfile::TempDir, Host) {
    let directory = tempfile::tempdir().unwrap();
    let from = path(host);
    std::fs::copy(&from, directory.path().join("device.enc")).unwrap();
    std::fs::copy(
        from.with_extension("sync.json"),
        directory.path().join("device.sync.json"),
    )
    .unwrap();
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some("device.enc"))
            .unwrap()
            .unwrap();
    (
        directory,
        Host {
            url: remote_url.to_owned(),
            vault: Mutex::new((vault, credentials)),
        },
    )
}

/// Device A with `count` items, connected to a chain-capable server.
async fn connected(count: usize) -> (tempfile::TempDir, Host, Arc<Mutex<Remote>>) {
    let vault = Vault::from_entries(entries(count), None);
    let (directory, vault, credentials) = crate::vault::test::persist_fixture(vault, "a.enc");
    let remote = Arc::new(Mutex::new(Remote::default()));
    let host = Host {
        url: serve(remote.clone()),
        vault: Mutex::new((vault, credentials)),
    };
    engine::sync(&host, None, Bind::Enable).await.unwrap();
    assert_eq!(requests(&remote), ["PUT if-none-match *"]);
    (directory, host, remote)
}

fn transferred(remote: &Mutex<Remote>) -> (usize, usize) {
    let mut remote = remote.lock().unwrap();
    let bytes = (remote.up, remote.down);
    (remote.up, remote.down) = (0, 0);
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn one_item_changes_travel_as_small_deltas_in_both_directions() {
    let (_a_dir, a, remote) = connected(300).await;
    let snapshot = std::fs::read(path(&a)).unwrap().len();
    let (_b_dir, b) = second_device(&a, &a.url);
    transferred(&remote);

    rename(&a, 7, "Edited on A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    let (up, _) = transferred(&remote);
    // One renamed item is one padded delta: the smallest 1 KiB bucket.
    assert_eq!(
        up,
        crate::encryption::DELTA_PAD_FLOOR,
        "snapshot {snapshot}"
    );

    // B has no sync base yet: its untouched file is the chain's anchor.
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    let (_, down) = transferred(&remote);
    // The chain body: magic, one record prefix (kind, version, length), the record.
    assert_eq!(down, 4 + 41 + crate::encryption::DELTA_PAD_FLOOR);
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    requests(&remote);

    // Several local transactions become one delta; A follows from its base.
    rename(&b, 1, "First on B");
    rename(&b, 2, "Second on B");
    {
        let mut guard = b.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        assert!(vault.delete_entry(Target::Id(3), credentials).unwrap());
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(2))]);
    assert_eq!(data(&a), data(&b));
    assert_eq!(remote.lock().unwrap().deltas.len(), 2);

    // A reopened vault keeps working from its sealed base.
    let reopened = {
        let (vault, credentials) = &*a.vault.lock().unwrap();
        let mut credentials = credentials.clone();
        let (_, reopened) = persistence::lookup_vault_in(
            _a_dir.path(),
            &mut credentials,
            Some(&vault.metadata.filename),
        )
        .unwrap()
        .unwrap();
        reopened
    };
    assert_eq!(reopened.data, data(&a));
    a.vault.lock().unwrap().0 = reopened;
    rename(&a, 9, "After reopening");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
}

/// Transaction storage sends and receives deltas too; a delta spanning
/// several revisions replaces its committed state in one step.
#[tokio::test(flavor = "multi_thread")]
async fn transaction_storage_vaults_exchange_deltas() {
    let (a_dir, a, remote) = connected(300).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    rename(&a, 5, "Edited on migrated A");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    for id in 10..13 {
        rename(&b, id, "Edited on B");
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(2))]);
    assert_eq!(data(&a), data(&b));
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, reopened) = persistence::lookup_vault_in(a_dir.path(), &mut credentials, Some("a.enc"))
        .unwrap()
        .unwrap();
    assert!(reopened.uses_transaction_storage());
    assert_eq!(reopened.data, data(&b));
    assert_eq!(
        engine::sync(&a, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_installs_the_anchor_and_applies_the_chain() {
    let (_a_dir, a, remote) = connected(50).await;
    rename(&a, 1, "Changed");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(&a, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let filename = download.install(directory.path()).unwrap();
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some(&filename))
            .unwrap()
            .unwrap();
    let c = Host {
        url: a.url.clone(),
        vault: Mutex::new((vault, credentials)),
    };
    requests(&remote);
    engine::sync(&c, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    assert_eq!(data(&c), data(&a));
}

/// Every way a server can misuse the chain is detected; the receiving vault
/// stays exactly as it was and reports a sync error.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_reordered_dropped_replayed_and_spliced_deltas_are_rejected() {
    for attack in ["tamper", "reorder", "drop", "replay", "splice", "foreign"] {
        let (_a_dir, a, remote) = connected(40).await;
        let (_b_dir, b) = second_device(&a, &a.url);
        for id in 1..=3 {
            rename(&a, id, &format!("Edit {id}"));
            engine::sync(&a, None, Bind::Existing).await.unwrap();
        }
        let before = data(&b);
        let file = std::fs::read(path(&b)).unwrap();
        {
            let mut remote = remote.lock().unwrap();
            match attack {
                "tamper" => {
                    let last = remote.deltas[1].1.len() - 1;
                    remote.deltas[1].1[last] ^= 1;
                }
                "reorder" => {
                    let (first, second) = (remote.deltas[0].1.clone(), remote.deltas[1].1.clone());
                    remote.deltas[0].1 = second;
                    remote.deltas[1].1 = first;
                }
                "drop" => {
                    remote.deltas.remove(1);
                }
                "replay" => {
                    let replayed = remote.deltas[0].1.clone();
                    remote.version += 1;
                    let version = remote.version;
                    remote.deltas.push((version, replayed));
                }
                "splice" | "foreign" => {
                    // A record from another chain of the same vault, or a
                    // record of another vault's chain at the same position.
                    let other = if attack == "splice" {
                        let mut vault = b.vault.lock().unwrap();
                        let (vault, credentials) = &mut *vault;
                        let anchor = Position::anchor(&"ab".repeat(32), 1 << 20).unwrap();
                        vault
                            .encode_delta(
                                credentials,
                                BaseState {
                                    position: Position {
                                        seq: 1,
                                        ..anchor.clone()
                                    },
                                    ..BaseState::of(vault, anchor)
                                },
                            )
                            .unwrap()
                            .unwrap()
                            .bytes
                    } else {
                        let mut record = remote.deltas[1].1.clone();
                        record[8] ^= 1; // vault ID
                        record
                    };
                    remote.deltas[1].1 = other;
                }
                _ => unreachable!(),
            }
        }
        requests(&remote);
        let error = engine::sync_checked(&b, None, Bind::Existing)
            .await
            .unwrap_err();
        assert!(error.stuck.is_some(), "{attack}: {}", error.message);
        // The incremental attempt fails over to the full chain, which fails too.
        assert_eq!(
            requests(&remote),
            [format!("GET if-none-match {}", tag(1)), "GET".to_owned()],
            "{attack}"
        );
        assert_eq!(data(&b), before, "{attack}");
        assert_eq!(std::fs::read(path(&b)).unwrap(), file, "{attack}");
    }
}

/// A server that serves an older chain (a rollback of its storage) is
/// detected as a rolled-back snapshot is today.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_chain_is_detected_and_needs_review() {
    let (_a_dir, a, remote) = connected(20).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    for id in 1..=3 {
        rename(&a, id, &format!("Edit {id}"));
        engine::sync(&a, None, Bind::Existing).await.unwrap();
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    let before = data(&b);
    // Restore the server to the state after the first delta: the device's
    // version is no longer in the chain, so it is served the full chain.
    remote.lock().unwrap().deltas.truncate(1);
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .starts_with(crate::vault::sync::ROLLBACK_PREFIX),
        "{}",
        error.message
    );
    assert_eq!(data(&b), before);
}

/// Missing local base and a gap both fall back to the full chain.
#[tokio::test(flavor = "multi_thread")]
async fn gaps_fall_back_to_the_full_chain() {
    let (_a_dir, a, remote) = connected(30).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "One");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 2, "Two");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // B lost its sync base: the next record does not start at its file.
    std::fs::remove_file(crate::cloud::base_path(&path(&b))).unwrap();
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("GET if-none-match {}", tag(2)), "GET".to_owned()]
    );
    assert_eq!(data(&b), data(&a));
    // The full download left a fresh base: the next change is incremental.
    rename(&a, 3, "Three");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(3))]);
    assert_eq!(data(&b), data(&a));
}

/// Two devices editing concurrently: the second delta is rejected by the
/// compare-and-swap, the conflict is reviewed against the reconstructed
/// cloud state, and the resolution uploads a full snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_deltas_go_through_conflict_review() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    // B needs a sync base to describe its own edit as a delta.
    rename(&a, 2, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 1, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "From B");
    requests(&remote);
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("conflict"), "{}", error.message);
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2)), "GET".to_owned()]
    );
    let review = engine::review(&b, None).await.unwrap();
    assert_eq!(review.items.len(), 1);
    let choices = review.items[0]
        .fields
        .iter()
        .map(|field| crate::cloud::Choice {
            id: 1,
            field: field.field.clone(),
            side: crate::cloud::Side::Remote,
        })
        .collect();
    let resolved = engine::resolve(
        &b,
        None,
        crate::cloud::Resolution {
            token: review.token,
            choices,
        },
    )
    .await
    .unwrap();
    assert!(resolved.synced, "{}", resolved.message);
    // The merged state is not a revision difference of the cloud base.
    let log = requests(&remote);
    assert!(log.iter().any(|r| r.starts_with("PUT if-match")), "{log:?}");
    assert_eq!(
        b.vault.lock().unwrap().0.item(1).unwrap().entry.name,
        "From A"
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    drop(b_dir);
}

/// Differential check: a delta derived from any sequence of edits, applied to
/// the base, reproduces the sender's state exactly.
#[test]
fn deltas_reproduce_the_sender_state() {
    let (_directory, mut vault, mut credentials) =
        crate::vault::test::persist_fixture(Vault::from_entries(entries(60), None), "d.enc");
    let base_data = vault.data.clone();
    let position = Position::anchor(&"cd".repeat(32), 1 << 20).unwrap();
    let base = BaseState::of(&vault, position.clone());
    for round in 0..20 {
        let id = 1 + (round * 7) % 60;
        match round % 3 {
            0 => {
                vault
                    .update_entry_with_limit(
                        crate::types::EntryUpdate {
                            target: Target::Id(id),
                            update: crate::types::EntryChanges {
                                name: Some(format!("Round {round}")),
                                ..Default::default()
                            },
                            password: None,
                        },
                        &mut credentials,
                        0,
                    )
                    .unwrap();
            }
            1 => {
                vault
                    .add_entry(
                        crate::types::PasswordEntry {
                            name: format!("Added {round}"),
                            username: None,
                            password: "p".into(),
                            url: None,
                            notes: None,
                            copy: false,
                        },
                        &mut credentials,
                    )
                    .unwrap();
            }
            _ => {
                vault
                    .delete_entry(Target::Id(id), &mut credentials)
                    .unwrap();
            }
        }
    }
    vault.purge_trash(None, &mut credentials).unwrap();
    let delta = vault
        .encode_delta(&credentials, base.clone())
        .unwrap()
        .unwrap();
    let (record, after) = (delta.bytes, delta.after);
    assert_eq!(after.position.seq, 1);
    let blobs = vault.store.blob_dir(&credentials).unwrap();
    let (overlay, folded, revision, next_item_id) = fold(
        &base_data,
        &credentials,
        &blobs,
        position.clone(),
        std::slice::from_ref(&record),
    )
    .unwrap();
    assert_eq!(folded, after.position);
    let mut rebuilt = base_data.clone();
    adopt(&mut rebuilt, overlay, revision, next_item_id);
    assert_eq!(rebuilt, vault.data);

    // The record is bound to its position and authenticated.
    let shifted = Position {
        last: [9; 32],
        ..position.clone()
    };
    assert_eq!(
        fold(
            &base_data,
            &credentials,
            &blobs,
            shifted,
            std::slice::from_ref(&record)
        )
        .err(),
        Some(ChainError::Gap)
    );
    let mut tampered = record.clone();
    tampered[FIXED + 30] ^= 1;
    assert_eq!(
        fold(
            &base_data,
            &credentials,
            &blobs,
            position.clone(),
            &[tampered]
        )
        .err(),
        Some(ChainError::Gap)
    );
    let other = crate::vault::test::key(7);
    assert_eq!(
        fold(
            &base_data,
            &other,
            &blobs,
            position.clone(),
            std::slice::from_ref(&record)
        )
        .err(),
        Some(ChainError::Gap)
    );
    // Applied to a different state, the summary does not match.
    let mut diverged = base_data.clone();
    diverged.items.get_mut(&ItemId(50)).unwrap().revision += 1;
    assert!(matches!(
        fold(&diverged, &credentials, &blobs, position, &[record]),
        Err(ChainError::Rejected(_))
    ));
}

#[test]
fn the_sync_base_is_sealed_compact_and_bound_to_its_checkpoint() {
    let (_directory, vault, credentials) =
        crate::vault::test::persist_fixture(Vault::from_entries(entries(1000), None), "b.enc");
    let digest = "ef".repeat(32);
    let state = vault.sync_base_at_anchor(&digest, 4096).unwrap();
    let version = "12".repeat(32);
    let own = crate::encryption::key_block(&credentials).unwrap().digest();
    let sealed = vault
        .seal_sync_base(&credentials, &version, &digest, state.clone(), own)
        .unwrap();
    // A commit point, not an item list: its size does not grow with the vault.
    assert!(sealed.len() < 400, "{} bytes", sealed.len());
    let opened = SyncBase::open(&credentials, &vault.data.vault_id, &sealed).unwrap();
    assert_eq!(opened.state, state);
    assert_eq!(
        (opened.version.as_str(), opened.digest.as_str()),
        (version.as_str(), digest.as_str())
    );
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(SyncBase::open(&credentials, &vault.data.vault_id, &tampered).is_none());
    assert!(SyncBase::open(&credentials, &[3; 16], &sealed).is_none());
    let other = crate::vault::test::key(9);
    assert!(SyncBase::open(&other, &vault.data.vault_id, &sealed).is_none());
    // The synchronized key block is authenticated: changing it in the
    // cleartext header makes the base unreadable.
    let mut relabeled = sealed.clone();
    relabeled[30] ^= 1;
    assert!(SyncBase::open(&credentials, &vault.data.vault_id, &relabeled).is_none());
    let checkpoint = (Some(version.as_str()), Some(digest.as_str()));
    assert_eq!(
        vault.sync_provenance(&credentials, Some(&sealed), checkpoint),
        Provenance::Synced(state.revision)
    );
    assert_eq!(
        vault.sync_provenance(&credentials, None, checkpoint),
        Provenance::Unknown
    );
    assert_eq!(
        vault.sync_provenance(
            &credentials,
            Some(&sealed),
            (Some("34".repeat(32).as_str()), Some(digest.as_str()))
        ),
        Provenance::Unknown,
        "a base for another checkpoint proves nothing"
    );
    // A base synchronized under another key block (the cloud's, before a
    // local credential change) shows the change and never yields a delta.
    let earlier = vault
        .seal_sync_base(&credentials, &version, &digest, state.clone(), [7; 32])
        .unwrap();
    assert_eq!(
        vault.sync_provenance(&credentials, Some(&earlier), checkpoint),
        Provenance::ChangedHere
    );
    // A base for another checkpoint is never used for a delta.
    let mut changed = vault;
    let mut key = credentials.clone();
    changed.delete_entry(Target::Id(1), &mut key).unwrap();
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&sealed),
        (Some("34".repeat(32).as_str()), Some(digest.as_str())),
        (&digest, 4096),
    );
    assert!(outgoing.delta.is_none() && outgoing.full.is_some());
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&earlier),
        (Some(version.as_str()), Some(digest.as_str())),
        (&"00".repeat(32), 1 << 20),
    );
    assert!(
        outgoing.delta.is_none(),
        "another key block needs a full snapshot"
    );
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&sealed),
        (Some(version.as_str()), Some(digest.as_str())),
        (&"00".repeat(32), 1 << 20),
    );
    assert!(outgoing.delta.is_some());
}

#[test]
fn varints_round_trip() {
    for value in [0, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
        let mut out = Vec::new();
        put_varint(&mut out, value);
        let mut slice = &out[..];
        assert_eq!(take_varint(&mut slice), Some(value));
        assert!(slice.is_empty());
    }
    assert_eq!(take_varint(&mut &[0x80u8][..]), None);
}

#[test]
fn delta_records_are_never_vault_files() {
    let record = [
        DELTA_MAGIC.as_slice(),
        &[FORMAT, 0, 0, 0],
        &[0; FIXED - 8 + SEAL + PREFIX],
    ]
    .concat();
    assert!(is_delta(&record));
    assert!(crate::encryption::validate_vault_header(&record).is_err());
}

fn block(host: &Host) -> [u8; 32] {
    crate::encryption::key_block(&host.vault.lock().unwrap().1)
        .unwrap()
        .digest()
}

fn rekey(host: &Host, password: &PasswordType) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    vault.rekey(credentials, password.clone()).unwrap();
}

/// Opens `host`'s storage from disk with a password alone: it succeeds only
/// when the stored key block wraps the data key under that password.
fn reopen(directory: &std::path::Path, host: &Host, password: &PasswordType) -> VaultData {
    let filename = host.vault.lock().unwrap().0.metadata.filename.clone();
    let (_, reopened) =
        persistence::lookup_vault_in(directory, &mut password.clone().into(), Some(&filename))
            .unwrap()
            .expect("the stored key block opens with this password");
    reopened.data
}

/// A credential change is one full snapshot; every device holding the data
/// key adopts its key block, whether it downloads that snapshot alone (C) or
/// as the anchor of a chain whose deltas were uploaded after the change (B),
/// and its local storage then opens with the new password. Deltas resume.
/// After a rotation the other device's session cannot read the cloud copy.
#[tokio::test(flavor = "multi_thread")]
async fn credential_changes_travel_as_one_snapshot_and_rotations_need_credentials() {
    let (_a_dir, a, remote) = connected(300).await;
    let (b_dir, b) = second_device(&a, &a.url);
    let (c_dir, c) = second_device(&a, &a.url);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(1))]);
    engine::sync(&c, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&c), data(&a));
    assert_eq!(block(&c), block(&a));
    assert_eq!(reopen(c_dir.path(), &c, &password), data(&a));

    // A's first edit after the change goes up as a delta before B has seen
    // the change, so B receives the new key block only as the chain anchor.
    rename(&a, 4, "After the credential change");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    assert_ne!(block(&b), block(&a));
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        block(&b),
        block(&a),
        "B's session adopted the anchor's key block"
    );
    assert_eq!(
        reopen(b_dir.path(), &b, &password),
        data(&a),
        "B's storage persisted the anchor's key block"
    );

    rename(&a, 5, "Deltas resume");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&b), data(&a));

    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault.rotate_data_key(credentials, &password).unwrap();
    }
    rename(&a, 6, "After rotation");
    let old_key = remote.lock().unwrap().write_key.clone();
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // The snapshot under the new data key proves the old write key and
    // replaces it in the same commit.
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(4))]);
    assert_ne!(remote.lock().unwrap().write_key, old_key);
    rename(&a, 7, "Deltas resume after rotation");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(5))]
    );
    let before = data(&b);
    let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
    assert!(error.contains("rotated on another device"), "{error}");
    assert_eq!(data(&b), before, "local vault preserved");
    // B's own edit cannot replace the rotated copy: its write key is the old one.
    rename(&b, 8, "Stale key");
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.stuck.is_some(), "{}", error.message);
    assert_eq!(
        data(&a).items[&ItemId(7)].entry.name,
        "Deltas resume after rotation"
    );
}

/// Deltas reference attachments as blobs instead of carrying them: the
/// server is asked for (and sent) only the blobs it or a device lacks, an
/// edit next to an attachment moves no attachment bytes, and each device
/// keeps the content as its own local blob.
#[tokio::test(flavor = "multi_thread")]
async fn attachments_travel_once_as_blobs_and_deltas_only_reference_them() {
    let (a_dir, a, remote) = connected(20).await;
    let (b_dir, b) = second_device(&a, &a.url);
    let blobs = |directory: &std::path::Path, name: &str| {
        std::fs::read_dir(directory.join(format!("{name}.storage")).join("blobs"))
            .map_or(0, |entries| entries.count())
    };
    let content = Zeroizing::new((0..300_000u32).map(|i| (i % 253) as u8).collect::<Vec<_>>());
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .add_attachment(&Target::Id(4), "scan.pdf", content.clone(), credentials)
            .unwrap();
    }
    transferred(&remote);
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // The server names the blob it lacks; the delta is sent again after it.
    assert_eq!(
        requests(&remote),
        [
            format!("PUT delta if-match {}", tag(1)),
            "PUT blob".to_owned(),
            format!("PUT delta if-match {}", tag(1)),
        ]
    );
    let (up, _) = transferred(&remote);
    assert!(
        up < content.len() + 8 * 1024,
        "the content is sent once: {up} bytes"
    );
    assert_eq!(remote.lock().unwrap().blobs.len(), 1);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("GET if-none-match {}", tag(1)),
            "GET blob".to_owned()
        ]
    );
    assert_eq!(data(&b), data(&a));
    assert_eq!(blobs(b_dir.path(), "device.enc"), 1);
    {
        let (vault, _) = &*b.vault.lock().unwrap();
        assert_eq!(
            *vault.attachment_data(&Target::Id(4), "scan.pdf").unwrap(),
            *content
        );
    }
    // B edits the item: the delta references the blob the server holds, and
    // A applies it with the blob it already has.
    transferred(&remote);
    rename(&b, 4, "Renamed on B");
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT delta if-match {}", tag(2)),
            format!("GET if-none-match {}", tag(2)),
        ]
    );
    let (up, down) = transferred(&remote);
    assert!(up < 4096 && down < 4096, "{up} up, {down} down");
    assert_eq!(data(&a), data(&b));
    assert_eq!(blobs(a_dir.path(), "a.enc"), 1);
    // A full snapshot still embeds the content, so a new device needs no blobs.
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(&a, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    download.install(directory.path()).unwrap();
    assert_eq!(requests(&remote), ["GET".to_owned()]);
    // Removing it on A removes B's blob once B applies the change.
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .remove_attachment(&Target::Id(4), "scan.pdf", credentials)
            .unwrap();
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(blobs(a_dir.path(), "a.enc"), 0);
    assert_eq!(blobs(b_dir.path(), "device.enc"), 0);
}

/// Syncs `host` into a conflict and resolves every field for the cloud
/// side; returns the recovery copies (LOCAL, CLOUD) it installed.
async fn resolve(host: &Host) -> [std::path::PathBuf; 2] {
    let error = engine::sync_checked(host, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("conflict"), "{}", error.message);
    let review = engine::review(host, None).await.unwrap();
    let choices = review
        .items
        .iter()
        .flat_map(|item| {
            item.fields.iter().map(|field| crate::cloud::Choice {
                id: item.id,
                field: field.field.clone(),
                side: crate::cloud::Side::Remote,
            })
        })
        .collect();
    let resolution = crate::cloud::Resolution {
        token: review.token,
        choices,
    };
    let resolved = engine::resolve(host, None, resolution).await.unwrap();
    assert!(resolved.synced, "{}", resolved.message);
    // "Encrypted recovery copies: LOCAL (local), CLOUD (cloud)." The test
    // host keeps them in the temporary directory.
    let (_, copies) = resolved.message.split_once("copies: ").unwrap();
    let (local, rest) = copies.split_once(" (local), ").unwrap();
    let (cloud, _) = rest.split_once(" (cloud)").unwrap();
    [local, cloud].map(|name| std::env::temp_dir().join(name))
}

fn remove_copies(copies: &[std::path::PathBuf]) {
    for copy in copies {
        std::fs::remove_file(copy).unwrap();
        crate::cloud::remove_binding(copy).unwrap();
    }
}

/// Conflict review merges items field by field, but a credential cannot be
/// merged: the side that changed it since the last sync keeps it. A cloud
/// credential change survives B's merge (and the cloud recovery copy opens
/// with it); a change B made itself survives the next merge.
#[tokio::test(flavor = "multi_thread")]
async fn conflict_merges_keep_the_credential_change_of_the_side_that_made_it() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 2, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();

    // A changes credentials, then edits as a delta; B edits concurrently.
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&a, 1, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "From B");
    requests(&remote);
    let [local_copy, cloud_copy] = resolve(&b).await;
    assert_eq!(block(&b), block(&a), "the cloud credential change survives");
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    let mut only_password = VaultCredentials::from(password.clone());
    let opened = decrypt_file(&mut only_password, &std::fs::read(&cloud_copy).unwrap());
    remove_copies(&[local_copy, cloud_copy]);
    assert!(
        opened.is_ok(),
        "the cloud recovery copy carries the cloud key block"
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(block(&a), block(&b));

    // Now B changes credentials while A edits the same item.
    let own = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
    rekey(&b, &own);
    rename(&b, 3, "From B again");
    rename(&a, 3, "From A again");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    remove_copies(&resolve(&b).await);
    assert_ne!(block(&b), block(&a), "B kept its own credential change");
    assert_eq!(reopen(b_dir.path(), &b, &own), data(&b));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(block(&a), block(&b), "A adopted B's credential change");
}

/// A device set up by downloading `a`'s vault and unlocking it with `a`'s
/// credentials (the first unlock converts the download).
async fn downloaded_device(a: &Host) -> (tempfile::TempDir, Host) {
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(a, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let filename = download.install(directory.path()).unwrap();
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some(&filename))
            .unwrap()
            .unwrap();
    let host = Host {
        url: a.url.clone(),
        vault: Mutex::new((vault, credentials)),
    };
    (directory, host)
}

/// What `host` knows about the credentials it last synchronized.
fn provenance(host: &Host) -> Provenance {
    let guard = host.vault.lock().unwrap();
    let (vault, credentials) = &*guard;
    let path = vault.sync_path().unwrap();
    let state = crate::cloud::binding(&path).unwrap().unwrap();
    vault.sync_provenance(
        credentials,
        crate::cloud::read_base(&path).as_deref(),
        (state.version.as_deref(), state.digest.as_deref()),
    )
}

/// The first unlock of a download seals the base of exactly the downloaded
/// anchor, before any local edit can replace it. An edit before the first
/// sync then uploads as a delta from that base, and a device edited before
/// its first sync still adopts a credential change the cloud made meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_seals_its_base_at_first_unlock_before_any_edit() {
    let (_a_dir, a, remote) = connected(50).await;
    let (b_dir, b) = downloaded_device(&a).await;
    assert_eq!(provenance(&b), Provenance::Synced(data(&a).revision));
    assert!(
        !crate::cloud::binding(&path(&b))
            .unwrap()
            .unwrap()
            .downloaded,
        "the download mark is consumed"
    );
    // The base names the real anchor: C's first upload is a delta that A
    // (and every receiver) verifies against the chain.
    let (_c_dir, c) = downloaded_device(&a).await;
    rename(&c, 3, "From C");
    requests(&remote);
    engine::sync(&c, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&c));

    // B was edited before its first sync while A changed credentials.
    rename(&b, 1, "From B");
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    remove_copies(&resolve(&b).await);
    assert_eq!(block(&b), block(&a), "the cloud credential change survives");
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
}

/// A synchronized device without a base (copied here without one) recovers
/// it from the verified chain after a "not modified" reply. When that
/// download fails, the sync reports it instead of succeeding, and the
/// missing provenance never counts as a local credential change: a later
/// merge takes the cloud's credential change.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_base_recovery_is_reported_and_never_keeps_old_credentials() {
    let (_a_dir, a, remote) = connected(50).await;
    // The cloud head is a delta, so a copied file is not the anchor itself
    // (a file that is gets its base without a download, by its digest).
    rename(&a, 2, "Delta head");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (_d_dir, d) = second_device(&a, &a.url);
    assert_eq!(provenance(&d), Provenance::Unknown);
    requests(&remote);
    engine::sync(&d, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("GET if-none-match {}", tag(2)), "GET".to_owned()],
        "the unchanged cloud chain is fetched once to verify the base"
    );
    assert_eq!(provenance(&d), Provenance::Synced(data(&a).revision));
    engine::sync(&d, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(2))]);

    let (b_dir, b) = second_device(&a, &a.url);
    remote.lock().unwrap().fail_downloads = 1;
    let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
    assert!(error.contains("baseline could not be verified"), "{error}");
    assert_eq!(provenance(&b), Provenance::Unknown);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "From B");
    remove_copies(&resolve(&b).await);
    assert_eq!(block(&b), block(&a), "the cloud credential change survives");
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
}

/// An upload that completes after the session changed credentials (here a
/// rewrap while the upload was in flight) seals its base under the key block
/// it uploaded, never the session's new one: the next upload is a full
/// snapshot that carries the new key block, which the other device then
/// adopts.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_finishing_after_a_credential_change_forces_a_full_snapshot_next() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Before");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);

    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    rename(&a, 2, "In flight");
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    let (synced, ()) = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        rekey(&a, &password);
        release.send(()).unwrap();
    });
    synced.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    assert_eq!(
        provenance(&a),
        Provenance::ChangedHere,
        "the base records the uploaded key block, not the session's new one"
    );

    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(3))]);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(block(&b), block(&a));
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&a));
}

/// A server restored to an older snapshot cannot bring back the credential
/// it carried: after P0 -> P1 synchronized, a merge against the rolled-back
/// P0 copy keeps P1, because the cloud copy is not newer than this device's
/// authenticated synchronized revision.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_never_adopts_a_rolled_back_cloud_credential() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let old = std::fs::read(path(&a)).unwrap();
    let old_block = block(&a);

    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(block(&b), block(&a));

    // The server is restored to the P0 snapshot; B then edits.
    crate::vault::sync::engine_tests::publish(&remote, old);
    rename(&b, 2, "From B");
    remove_copies(&resolve(&b).await);
    assert_ne!(
        block(&b),
        old_block,
        "the rolled-back credential is ignored"
    );
    assert_eq!(block(&b), block(&a));
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    let uploaded = remote.lock().unwrap().bytes.clone();
    assert_eq!(
        crate::encryption::file_key_block(&uploaded),
        Some(block(&a)),
        "the merged upload carries P1"
    );
}

/// A write key the server refuses on the version this device synchronized
/// is a stuck error, not a retry loop; the local vault is preserved.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_write_key_is_reported_and_retried_only_after_a_change() {
    let (_a_dir, a, remote) = connected(40).await;
    remote.lock().unwrap().write_key = Some("00".repeat(32));
    rename(&a, 2, "Refused");
    let before = data(&a);
    requests(&remote);
    let error = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap_err();
    assert_eq!(error.message, crate::cloud::WRITE_REFUSED);
    assert!(error.stuck.is_some());
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1)), "HEAD".to_owned()]
    );
    assert_eq!(data(&a), before);
}

const ROTATION_PASSWORD: &str = "Cedar-Lantern-Quartz-9274!";

/// Device A on a password (rotation needs the vault's own credential),
/// synchronized once more so the cloud holds that key block.
async fn rotatable(count: usize) -> (tempfile::TempDir, Host, Arc<Mutex<Remote>>) {
    let (directory, a, remote) = connected(count).await;
    rekey(&a, &PasswordType::Password(ROTATION_PASSWORD.into()));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    requests(&remote);
    (directory, a, remote)
}

fn rotate_session(vault: &mut Vault, credentials: &mut VaultCredentials) {
    vault
        .rotate_data_key(
            credentials,
            &PasswordType::Password(ROTATION_PASSWORD.into()),
        )
        .unwrap();
}

fn rotate(host: &Host) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    rotate_session(vault, credentials);
}

/// The write key the server holds, as its header value.
fn installed(remote: &Mutex<Remote>) -> Option<String> {
    remote.lock().unwrap().write_key.clone()
}

/// The session's own write key, as a header value.
fn own_write_key(host: &Host) -> String {
    let guard = host.vault.lock().unwrap();
    hex::encode(*write_key(&guard.1, &guard.0.data.vault_id).unwrap())
}

/// Earlier write keys the vault keeps.
fn kept_write_keys(host: &Host) -> usize {
    host.vault
        .lock()
        .unwrap()
        .0
        .store
        .write_keys()
        .unwrap()
        .len()
}

/// The cloud snapshot's key block.
fn cloud_block(remote: &Mutex<Remote>) -> [u8; 32] {
    crate::encryption::file_key_block(&remote.lock().unwrap().bytes).unwrap()
}

/// Review finding 1: the vault's credentials change between reading the
/// snapshot and preparing its upload. The upload never pairs one data key's
/// snapshot with another's write keys: the sync starts over, and uploads
/// the new snapshot with the key the server holds plus its replacement.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_never_pairs_a_snapshot_with_another_data_keys_write_keys() {
    let (_a_dir, a, remote) = rotatable(30).await;
    let old = installed(&remote);
    rename(&a, 2, "Read before the rotation");
    before_next_session(rotate_session);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(
        cloud_block(&remote),
        block(&a),
        "the new data key's snapshot"
    );
    assert_ne!(installed(&remote), old);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    rename(&a, 3, "Deltas resume");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
}

/// Review finding 2: K0 -> K1, then K1 -> K2 while K1's upload is in flight.
/// K1's acknowledgement names the key the server now holds (K1's), which the
/// vault keeps, so the next upload proves it and installs K2's; afterwards
/// the vault keeps no earlier write key.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_during_another_rotations_upload_keeps_the_installed_key() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Under K1");
    let k1 = own_write_key(&a);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    let (synced, ()) = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        rotate(&a);
        release.send(()).unwrap();
    });
    synced.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(installed(&remote), Some(k1));
    assert_eq!(kept_write_keys(&a), 2, "K1's and K0's");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT if-match {}", tag(3))],
        "one upload: K1's key authorizes K2's"
    );
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    // The next commit drops the keys the server no longer holds.
    rename(&a, 3, "Under K2");
    assert_eq!(kept_write_keys(&a), 0);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(4))]
    );
}

/// Review finding 3: a rotation's snapshot commits but its reply is lost.
/// The retry finds the cloud equal to the local file; the next edit presents
/// the key this device last confirmed, which the server refuses while
/// naming the key it holds (the new one), and the upload goes through
/// with that key instead of getting stuck.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_whose_reply_was_lost_recovers_the_installed_key() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Rotated");
    remote.lock().unwrap().drop_replies = 1;
    assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT if-match {}", tag(2)), "GET".to_owned()],
        "the retry compares and finds both copies equal"
    );
    rename(&a, 3, "After the lost reply");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT if-match {}", tag(3)),
            format!("PUT delta if-match {}", tag(3))
        ]
    );
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    assert_eq!(
        data(&a).items[&ItemId(3)].entry.name,
        "After the lost reply"
    );
}

/// Review finding 4: the device stops right after a rotation, without its
/// sync base (it could not be written, or the process ended). The vault
/// reopened from disk still holds the write key the server expects, so
/// its next upload installs the new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_interrupted_before_any_sync_state_is_written_still_uploads() {
    let (a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Rotated, then stopped");
    let file = path(&a);
    let filename = a.vault.lock().unwrap().0.metadata.filename.clone();
    let _ = std::fs::remove_file(crate::cloud::base_path(&file));
    let url = a.url.clone();
    drop(a);
    let mut credentials = VaultCredentials::from(PasswordType::Password(ROTATION_PASSWORD.into()));
    let (_, vault) = persistence::lookup_vault_in(a_dir.path(), &mut credentials, Some(&filename))
        .unwrap()
        .unwrap();
    let a = Host {
        url,
        vault: Mutex::new((vault, credentials)),
    };
    let old = installed(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_ne!(installed(&remote), old);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
}
