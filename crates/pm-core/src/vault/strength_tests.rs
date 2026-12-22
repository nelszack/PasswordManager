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
    assert_eq!(len, MAGIC.len() + 4 + 24 + 4 * ENTRY + 16, "one chunk");
    drop(vault);

    let vault = reopen(directory.path());
    assert_eq!(audit(&vault), (vec![1, 2, 3], 0), "nothing rescored");
    assert_eq!(file(&vault).entries(), (4, true), "nothing rewritten");
    let vault = reopen(directory.path());
    assert_eq!(weak_list(&vault), 0, "the weak list recalls them too");
}

#[test]
fn single_adds_and_edits_are_scored_as_they_are_written_and_batches_by_the_audit() {
    let (directory, mut vault, mut credentials) = stored();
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
    assert_eq!(
        file(&vault).lookup(&["qwerty123", "abc123", STRONG]),
        [Some(0), Some(0), None]
    );
    // A batch (two passwords in one transaction, like an import) is left
    // for the next audit, which keeps its scores without a commit.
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
             Imported,https://imported.example,someone,iloveyou\n\
             Also imported,https://also.example,someone,sunshine\n",
            ConflictPolicy::Skip,
            false,
            None,
            10,
            &mut credentials,
        )
        .unwrap();
    assert_eq!(report.added, 2);
    assert_eq!(
        file(&vault).lookup(&["Batch-Harbor-Violet-3071", "1234", "iloveyou", "sunshine"]),
        [None; 4]
    );
    drop(vault);
    let vault = reopen(directory.path());
    // Weak: 2 (1234), 3 (password1), 4 (abc123), 6 (qwerty123) and the imports.
    let (weak, scored) = audit(&vault);
    assert_eq!(weak, [2, 3, 4, 6, 7, 8]);
    assert_eq!(
        scored, 6,
        "everything not written singly (items 1 and 3 share one)"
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
    let earlier: Vec<_> = (0..=(2 * 4 + SLACK) as u16)
        .map(|n| {
            let mut fingerprint = [0; FINGERPRINT];
            fingerprint[..2].copy_from_slice(&n.to_be_bytes());
            (fingerprint, zxcvbn::Score::Three)
        })
        .collect();
    assert!(kept.rewrite(&earlier));
    kept.record(&"letmein".into(), zxcvbn::Score::Zero);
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
fn the_scoring_worker_runs_submitted_jobs_in_order() {
    let (sender, received) = std::sync::mpsc::channel();
    for n in 0..3 {
        let sender = sender.clone();
        worker::submit(Box::new(move || sender.send(n).unwrap()));
    }
    let order: Vec<_> = (0..3)
        .map(|_| {
            received
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap()
        })
        .collect();
    assert_eq!(order, [0, 1, 2]);
}

#[test]
fn a_written_password_is_scored_on_the_worker_and_shared_with_the_item() {
    score_on_worker();
    let (_directory, mut vault, mut credentials) = stored();
    set_password(&mut vault, &mut credentials, 4, "abc123");
    let kept = file(&vault);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while kept.lookup(&["abc123"]) != [Some(0)] {
        assert!(std::time::Instant::now() < deadline, "never kept");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // The worker filled the item's own cache: reading it scores nothing.
    SCORED.set(0);
    assert_eq!(vault.password_score(4), Some(0));
    assert_eq!(SCORED.get(), 0);
}
