//! Kept strength scores: recalled after an unlock, bound to the exact
//! password, versioned, and never part of the vault's state.
use super::*;
use crate::vault::audit::SCORED;
use crate::vault::test::{key, persist_fixture};

const STRONG: &str = "Cedar-Lantern-Quartz-9274!";
const OTHER_STRONG: &str = "Velvet-Orchard-Comet-5816?";

fn entry(id: usize, password: &str) -> VaultEntry {
    VaultEntry {
        id,
        name: format!("Synthetic {id}"),
        username: Some(format!("person-{id}@example.invalid")),
        password: password.into(),
        ..Default::default()
    }
}
/// Items 1–3 have weak passwords, 4–5 strong ones.
fn stored() -> (tempfile::TempDir, Vault, VaultCredentials) {
    let entries = vec![
        entry(1, "password1"),
        entry(2, "letmein"),
        entry(3, "password1"),
        entry(4, STRONG),
        entry(5, OTHER_STRONG),
    ];
    persist_fixture(Vault::from_entries(entries, None), "vault.enc")
}
fn reopen(directory: &Path) -> Vault {
    persistence::lookup_vault_in(directory, &mut key(42), Some("vault.enc"))
        .unwrap()
        .expect("selected vault")
        .1
}
fn file(vault: &Vault) -> StrengthFile {
    vault.store.strength_file(vault.data.vault_id).unwrap()
}
/// The weak items an audit reports, and how many passwords it scored.
fn audit(vault: &Vault) -> (Vec<usize>, usize) {
    SCORED.set(0);
    let report = vault
        .audit_snapshot(&AuditOptions::default())
        .findings(None, None);
    let mut weak: Vec<_> = report.weak.iter().map(|label| label.id).collect();
    weak.sort_unstable();
    (weak, SCORED.take())
}
/// Scores a weak-password list computes before it is built.
fn weak_list(vault: &Vault) -> usize {
    SCORED.set(0);
    let filter = SearchFilter {
        list: ListOptions {
            weak: true,
            ..Default::default()
        },
        ..Default::default()
    };
    if let Some(pending) = vault.prepare_weak_list(&filter) {
        pending.finish(|| false).unwrap();
    }
    SCORED.take()
}
/// `count` entries for passwords no vault holds.
fn synthetic(count: usize) -> Vec<(Fingerprint, zxcvbn::Score)> {
    (0..count as u32)
        .map(|n| {
            let mut fingerprint = [0xa5; FINGERPRINT];
            fingerprint[..4].copy_from_slice(&n.to_be_bytes());
            (fingerprint, zxcvbn::Score::Three)
        })
        .collect()
}
fn set_password(vault: &mut Vault, credentials: &mut VaultCredentials, id: usize, password: &str) {
    assert!(
        vault
            .update_typed_entry_with_limit(
                TypedUpdate::from(EntryUpdate {
                    target: Target::Id(id),
                    update: EntryChanges::default(),
                    password: Some(password.into()),
                }),
                credentials,
                10,
            )
            .unwrap()
    );
}

#[test]
fn an_audit_after_an_unlock_recalls_scores_instead_of_rescoring() {
    let (directory, vault, _) = stored();
    // Four distinct passwords, scored once each and kept in one chunk.
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    let kept = file(&vault);
    assert_eq!(kept.entries(), (4, true));
    let len = fs::metadata(kept.path()).unwrap().len() as usize;
    assert_eq!(len, HEADER + CHUNK_OVERHEAD + 4 * ENTRY, "one chunk");
    drop(vault);

    let vault = reopen(directory.path());
    assert_eq!(audit(&vault), (vec![1, 2, 3], 0), "nothing rescored");
    assert_eq!(file(&vault).entries(), (4, true), "nothing rewritten");
    let vault = reopen(directory.path());
    assert_eq!(weak_list(&vault), 0, "the weak list recalls them too");
}

#[test]
fn writes_score_nothing_and_the_next_audit_keeps_what_it_scored() {
    let (directory, mut vault, mut credentials) = stored();
    SCORED.set(0);
    vault
        .add_typed_entry(
            TypedEntry {
                entry: crate::types::PasswordEntry {
                    name: "Added".into(),
                    username: None,
                    password: "qwerty123".into(),
                    url: None,
                    notes: None,
                    copy: false,
                },
                kind: ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![],
                tags: vec![],
                favorite: false,
            },
            &mut credentials,
        )
        .unwrap();
    set_password(&mut vault, &mut credentials, 4, "abc123");
    // A batch (two passwords in one transaction) and an import.
    let batch = [(1, "Batch-Harbor-Violet-3071"), (2, "1234")]
        .into_iter()
        .map(|(id, password)| {
            TypedUpdate::from(EntryUpdate {
                target: Target::Id(id),
                update: EntryChanges::default(),
                password: Some(password.into()),
            })
        })
        .collect();
    assert!(vault.update_many(batch, &mut credentials, 10).unwrap());
    let report = vault
        .import_contents(
            "name,url,username,password\n\
             Imported,https://imported.example,someone,iloveyou\n",
            ConflictPolicy::Skip,
            false,
            None,
            10,
            &mut credentials,
        )
        .unwrap();
    assert_eq!(report.added, 1);
    assert_eq!(SCORED.take(), 0, "no write scores a password");
    assert!(!file(&vault).path().exists(), "nor keeps a score");
    drop(vault);
    let vault = reopen(directory.path());
    // Weak: 2 (1234), 3 (password1), 4 (abc123), 6 (qwerty123), 7 (iloveyou).
    let (weak, scored) = audit(&vault);
    assert_eq!(weak, [2, 3, 4, 6, 7]);
    assert_eq!(scored, 7, "every password, once");
    assert_eq!(
        file(&vault).lookup(&["qwerty123", "abc123", "1234", "iloveyou"]),
        [Some(0); 4]
    );
    assert_eq!(audit(&reopen(directory.path())).1, 0);
}

#[test]
fn no_path_keeps_a_score_for_a_different_password() {
    let (directory, mut vault, mut credentials) = stored();
    assert_eq!(audit(&vault).0, [1, 2, 3]);
    // Edit: weak to strong and strong to weak.
    set_password(&mut vault, &mut credentials, 1, "Quiet-Meadow-Lantern-4410");
    set_password(&mut vault, &mut credentials, 4, "monkey");
    assert_eq!(audit(&vault).0, [2, 3, 4]);
    assert_eq!(audit(&reopen(directory.path())).0, [2, 3, 4]);
    // History restore brings the weak password back, and its score with it.
    assert!(
        vault
            .restore_password(Target::Id(1), 1, &mut credentials)
            .unwrap()
    );
    assert_eq!(audit(&vault).0, [1, 2, 3, 4]);
    assert_eq!(audit(&reopen(directory.path())).0, [1, 2, 3, 4]);
    // Trash and restore keep the item's password and so its score.
    assert!(vault.delete_entry(Target::Id(5), &mut credentials).unwrap());
    assert!(vault.restore_trashed(5, &mut credentials).unwrap());
    let (weak, scored) = audit(&vault);
    assert_eq!((weak, scored), (vec![1, 2, 3, 4], 0));
    // Items cloned into a transaction share the old cache only while their
    // password is unchanged, even if a mutation forgets to reset it.
    vault
        .transaction(TransactionScope::Entry(5), &mut credentials, |staged| {
            let item = staged.data.items.get_mut(&ItemId(5)).unwrap();
            item.entry.password = "dragon".into();
            Ok((true, ()))
        })
        .unwrap();
    assert_eq!(audit(&vault).0, [1, 2, 3, 4, 5]);
    assert_eq!(audit(&reopen(directory.path())).0, [1, 2, 3, 4, 5]);
}

#[test]
fn another_estimator_or_epoch_and_damaged_or_out_of_range_entries_are_rescored() {
    let (directory, mut original, mut credentials) = stored();
    let vault = &original;
    let kept = file(vault);
    // A file from another estimator: ignored, rescored, rewritten.
    let foreign = kept.for_estimator(ESTIMATOR + 1);
    assert!(foreign.rewrite(&[(
        foreign.fingerprint(&"password1".into()),
        zxcvbn::Score::Four
    )]));
    assert_eq!(kept.entries(), (0, false));
    assert_eq!(audit(vault), (vec![1, 2, 3], 4));
    assert_eq!(kept.entries(), (4, true));
    // An authenticated entry with an impossible score counts as absent;
    // the vault still opens and the password is scored again.
    assert!(kept.rewrite(&[]));
    assert!(kept.append_raw("letmein", 9));
    assert_eq!(
        (kept.entries(), kept.lookup(&["letmein"])),
        ((1, true), vec![None])
    );
    let vault = reopen(directory.path());
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    // A torn append ends the readable file; the next batch rewrites it.
    let mut bytes = fs::read(kept.path()).unwrap();
    bytes.extend_from_slice(&[0, 0, 0, 200, 1, 2, 3]);
    fs::write(kept.path(), &bytes).unwrap();
    assert!(!kept.entries().1);
    let vault = reopen(directory.path());
    assert_eq!(audit(&vault).1, 0, "the authenticated prefix still counts");
    assert!(kept.entries().1, "rewritten whole");
    // Garbage in place of the file opens like no file.
    fs::write(kept.path(), b"not a score file").unwrap();
    let vault = reopen(directory.path());
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    // A rotated data key starts a new epoch: the old file no longer opens.
    let password = PasswordType::Password(STRONG.into());
    original.rekey(&mut credentials, password.clone()).unwrap();
    original
        .rotate_data_key(&mut credentials, &password)
        .unwrap();
    assert_eq!(file(&original).entries(), (0, false));
    let mut session = password.into();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut session, Some("vault.enc"))
            .unwrap()
            .unwrap();
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    assert_eq!(file(&vault).entries(), (4, true));
}

#[test]
fn the_estimator_version_names_the_locked_zxcvbn_release() {
    let lock =
        fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).unwrap();
    let release = lock
        .split("[[package]]")
        .find(|package| package.contains("name = \"zxcvbn\""))
        .and_then(|package| package.lines().find(|line| line.starts_with("version = ")))
        .expect("zxcvbn in Cargo.lock");
    assert_eq!(
        release,
        format!("version = \"{ESTIMATOR_RELEASE}\""),
        "a zxcvbn update may score differently: bump ESTIMATOR, then ESTIMATOR_RELEASE"
    );
}

#[test]
fn kept_scores_are_derived_data_outside_the_vault_state() {
    let (directory, vault, _) = stored();
    let manifest_file = directory.path().join("vault.enc");
    let manifest = fs::read(&manifest_file).unwrap();
    let data = vault.data.clone();
    let export = |vault: &Vault| {
        let mut value: serde_json::Value =
            serde_json::from_slice(&vault.export_bytes(true).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("exported_at");
        value
    };
    let exported = export(&vault);
    assert_eq!(audit(&vault).1, 4);
    // No commit: the manifest, every revision and the exported state are
    // exactly as before.
    assert_eq!(fs::read(&manifest_file).unwrap(), manifest);
    assert_eq!(vault.data, data);
    assert_eq!(vault.vault_revision(), data.revision);
    assert_eq!(export(&vault), exported);
    let reopened = reopen(directory.path());
    assert_eq!(reopened.data, data);
    for (id, item) in &reopened.data.items {
        assert_eq!(item.revision, data.items[id].revision);
    }
    // The file holds neither a password nor a readable fingerprint.
    let bytes = fs::read(file(&vault).path()).unwrap();
    for password in ["password1", "letmein", STRONG] {
        let fingerprint = file(&vault).fingerprint(&password.into());
        assert!(
            !bytes
                .windows(password.len())
                .any(|w| w == password.as_bytes())
        );
        assert!(!bytes.windows(FINGERPRINT).any(|w| w == fingerprint));
    }
}

#[test]
fn an_audit_of_every_password_prunes_scores_of_removed_ones() {
    let (directory, vault, _) = stored();
    // Scores of many earlier passwords, as edits leave them, and the
    // current password of item 2.
    let kept = file(&vault);
    let mut earlier = synthetic(2 * 4 + SLACK + 1);
    earlier.push((kept.fingerprint(&"letmein".into()), zxcvbn::Score::Zero));
    assert!(kept.rewrite(&earlier));
    let (entries, appendable) = kept.entries();
    assert!(appendable && entries > 2 * 4 + SLACK, "{entries}");
    drop(vault);
    let vault = reopen(directory.path());
    let (_, scored) = audit(&vault);
    assert_eq!(scored, 3, "every password but item 2's");
    assert_eq!(file(&vault).entries(), (4, true), "only the live passwords");
    assert_eq!(audit(&reopen(directory.path())).1, 0);
}

#[test]
fn a_prune_keeps_the_scores_of_every_item_kind_and_the_trash() {
    // One login the audit covers, 300 software licenses it does not (the
    // weak list does), and a login that ends up in the trash.
    let mut entries = vec![entry(1, "password1"), entry(2, "letmein")];
    entries.extend((3..303).map(|id| entry(id, &format!("License-Key-{id}-Copper"))));
    let mut vault = Vault::from_entries(entries, None);
    for id in 3..303 {
        vault.data.items.get_mut(&ItemId(id)).unwrap().metadata.kind = ItemKind::SoftwareLicense;
    }
    let (directory, mut vault, mut credentials) = persist_fixture(vault, "vault.enc");
    // Enough scores of earlier passwords that the next audit prunes.
    let kept = file(&vault);
    assert!(kept.rewrite(&synthetic(2 * 302 + SLACK)));
    assert_eq!(weak_list(&vault), 302);
    assert!(vault.delete_entry(Target::Id(2), &mut credentials).unwrap());
    drop(vault);
    let vault = reopen(directory.path());
    assert_eq!(audit(&vault), (vec![1], 0));
    assert_eq!(
        kept.entries(),
        (302, true),
        "only, but every, live password"
    );
    assert!(
        kept.lookup(&["letmein", "License-Key-3-Copper"])
            .iter()
            .all(Option::is_some),
        "the trashed login's too"
    );
    assert_eq!(weak_list(&reopen(directory.path())), 0);
}

/// A cold audit of `vault` during which `land` runs after every password
/// was scored and before the scores are written; the session `land`
/// returns (if any) lives on until the audit ends. Returns the weak items.
fn audit_while(vault: Vault, land: impl FnOnce(Vault) -> Option<Vault> + 'static) -> Vec<usize> {
    let pending = vault.prepare_audit(&AuditOptions::default());
    let vault = std::rc::Rc::new(std::cell::Cell::new(Some(vault)));
    let landed = vault.clone();
    let after = std::rc::Rc::new(std::cell::Cell::new(None));
    let kept = after.clone();
    BEFORE_WRITE.set(Some(Box::new(move || {
        kept.set(Some(land(landed.take().unwrap())));
    })));
    SCORED.set(0);
    let snapshot = pending.finish(|| false).unwrap();
    assert!(after.take().is_some(), "landed before the write");
    assert_eq!(SCORED.take(), 4, "every password was scored");
    let mut weak: Vec<_> = snapshot
        .findings(None, None)
        .weak
        .iter()
        .map(|label| label.id)
        .collect();
    weak.sort_unstable();
    weak
}

#[test]
fn a_lock_or_sign_out_before_the_write_keeps_nothing() {
    let (directory, vault, _) = stored();
    let path = file(&vault).path().to_owned();
    let lock = |mut vault: Vault| {
        vault.zeroize();
        Some(vault)
    };
    assert_eq!(audit_while(vault, lock), [1, 2, 3]);
    assert!(!path.exists(), "nothing written after a lock");
    let vault = reopen(directory.path());
    assert_eq!(audit_while(vault, |_| None), [1, 2, 3]);
    assert!(!path.exists(), "nothing written after the session ended");
    // Unchanged, the same audit keeps its scores.
    let vault = reopen(directory.path());
    assert_eq!(audit_while(vault, Some), [1, 2, 3]);
    assert_eq!(audit(&reopen(directory.path())).1, 0);
}

#[test]
fn a_deletion_before_the_write_creates_nothing() {
    // The manifest is removed first, the storage directory after it.
    let (directory, vault, _) = stored();
    let path = file(&vault).path().to_owned();
    let root = path.parent().unwrap().to_owned();
    let removed = directory.path().join("vault.enc");
    assert_eq!(
        audit_while(vault, move |vault| {
            fs::remove_file(&removed).unwrap();
            Some(vault)
        }),
        [1, 2, 3]
    );
    assert!(
        root.is_dir() && !path.exists(),
        "no score for a deleted vault"
    );
    let (directory, vault, _) = stored();
    let path = file(&vault).path().to_owned();
    let root = path.parent().unwrap().to_owned();
    let deleted = directory.path().to_owned();
    assert_eq!(
        audit_while(vault, move |vault| {
            fs::remove_file(deleted.join("vault.enc")).unwrap();
            persistence::remove_transaction_storage(&deleted, "vault.enc").unwrap();
            Some(vault)
        }),
        [1, 2, 3]
    );
    assert!(!root.exists(), "the storage directory stays deleted");
}

#[test]
fn a_rotation_before_the_write_keeps_nothing_under_the_old_key() {
    let (directory, mut vault, mut credentials) = stored();
    let password = PasswordType::Password(STRONG.into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    let path = file(&vault).path().to_owned();
    assert_eq!(
        audit_while(vault, move |mut vault| {
            vault.rotate_data_key(&mut credentials, &password).unwrap();
            // The session goes on under the new key.
            Some(vault)
        }),
        [1, 2, 3]
    );
    assert!(!path.exists(), "nothing sealed under the rotated-away key");
    let mut session = PasswordType::Password(STRONG.into()).into();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut session, Some("vault.enc"))
            .unwrap()
            .unwrap();
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    assert_eq!(file(&vault).entries(), (4, true));
}

#[test]
fn no_write_makes_a_file_larger_than_a_read_accepts() {
    let size = |entries: usize| (HEADER + CHUNK_OVERHEAD + entries * ENTRY) as u64;
    // One chunk of `capacity()` entries fits the limit; one more would not.
    assert!(size(capacity()) <= MAX_FILE && size(capacity() + 1) > MAX_FILE);
    assert!(capacity() < 246_721, "{}", capacity());
    // The same rule under a limit small enough to reach. Entries whose
    // fingerprints sort above any real password's:
    let high = |count: u32| -> Vec<(Fingerprint, zxcvbn::Score)> {
        (0..count)
            .map(|n| {
                let mut fingerprint = [0xff; FINGERPRINT];
                fingerprint[12..].copy_from_slice(&n.to_be_bytes());
                (fingerprint, zxcvbn::Score::Three)
            })
            .collect()
    };
    MAX_FILE_FOR_TEST.set(Some(size(10)));
    let (_directory, vault, _) = stored();
    let kept = file(&vault);
    assert!(kept.rewrite(&high(11)));
    assert_eq!(fs::metadata(kept.path()).unwrap().len(), size(10));
    assert_eq!(kept.entries(), (10, true), "capped, and still read");
    // An append that would pass the limit rewrites the file instead, with
    // the smallest fingerprints of both: the four real ones and six others.
    // (A weak list, which does not know which scores are dead.)
    assert_eq!(weak_list(&vault), 4);
    assert_eq!(kept.entries(), (10, true));
    assert!(
        kept.lookup(&["password1", "letmein", STRONG, OTHER_STRONG])
            .iter()
            .all(Option::is_some)
    );
    MAX_FILE_FOR_TEST.set(None);
}

#[test]
fn more_passwords_than_fit_keep_one_subset_and_rewrite_nothing() {
    let size = |entries: usize| (HEADER + CHUNK_OVERHEAD + entries * ENTRY) as u64;
    // Room for two of the four distinct passwords.
    MAX_FILE_FOR_TEST.set(Some(size(2)));
    let (directory, vault, _) = stored();
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4));
    let kept = file(&vault);
    assert_eq!(kept.entries(), (2, true));
    let bytes = fs::read(kept.path()).unwrap();
    drop(vault);
    for _ in 0..3 {
        // The same two are recalled every time; the other two are scored
        // again and leave the file as it was (a rewrite would reseal it).
        assert_eq!(audit(&reopen(directory.path())), (vec![1, 2, 3], 2));
        assert_eq!(weak_list(&reopen(directory.path())), 2);
        assert_eq!(fs::read(kept.path()).unwrap(), bytes, "nothing written");
    }
    MAX_FILE_FOR_TEST.set(None);
}

#[test]
fn dead_scores_do_not_keep_live_ones_out_of_a_full_file() {
    let size = |entries: usize| (HEADER + CHUNK_OVERHEAD + entries * ENTRY) as u64;
    // Room for two entries, both taken by passwords no longer in the vault
    // whose fingerprints sort below any real one's.
    MAX_FILE_FOR_TEST.set(Some(size(2)));
    let (directory, vault, _) = stored();
    let kept = file(&vault);
    let dead = |n: u8| {
        let mut fingerprint = [0; FINGERPRINT];
        fingerprint[FINGERPRINT - 1] = n;
        (fingerprint, zxcvbn::Score::Three)
    };
    assert!(kept.rewrite(&[dead(0), dead(1)]));
    assert_eq!(audit(&vault), (vec![1, 2, 3], 4), "no score is known yet");
    drop(vault);
    // That audit dropped them, so two of the four are recalled from now on,
    // and nothing more is written.
    let bytes = fs::read(kept.path()).unwrap();
    for _ in 0..2 {
        assert_eq!(audit(&reopen(directory.path())), (vec![1, 2, 3], 2));
        assert_eq!(fs::read(kept.path()).unwrap(), bytes, "nothing written");
    }
    MAX_FILE_FOR_TEST.set(None);
}
