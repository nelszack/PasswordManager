use super::import::{import_csv, import_json};
use super::totp::{normalize_totp_configuration, parse_authenticator_configuration};

/// The time-based generator the production parser stores for `value`.
fn parse_totp_configuration(value: &str) -> Result<Totp, VaultError> {
    match parse_authenticator_configuration(value)?.1 {
        AuthenticatorState::Totp(totp) => Ok(totp),
        AuthenticatorState::Hotp { .. } => panic!("expected a time-based authenticator"),
    }
}
use super::*;
use proptest::prelude::*;
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn entry(id: usize, name: &str, password: &str) -> VaultEntry {
    VaultEntry {
        id,
        name: name.into(),
        username: Some("alice".into()),
        password: password.into(),
        url: Some("https://example.com".into()),
        created: "2020-01-01T00:00:00Z".into(),
        modified: "2020-01-01T00:00:00Z".into(),
        ..Default::default()
    }
}
fn memory() -> Vault {
    Vault::from_entries(
        vec![
            entry(1, "first", "secret"),
            entry(2, "second", "other-secret"),
        ],
        None,
    )
}
pub(super) fn key(byte: u8) -> VaultCredentials {
    crate::encryption::synthetic_session(byte, true)
}
fn credentials() -> VaultCredentials {
    key(42)
}
fn persisted() -> (tempfile::TempDir, Vault, VaultCredentials) {
    persist_fixture(memory(), "test.enc")
}
/// Own the temporary store for the complete fixture lifetime, including panics.
/// Callers supply their records and filename so each regression keeps its data.
pub(super) fn persist_fixture(
    mut vault: Vault,
    filename: &str,
) -> (tempfile::TempDir, Vault, VaultCredentials) {
    let directory = tempfile::tempdir().unwrap();
    let mut credentials = credentials();
    vault
        .install_new(directory.path(), filename, &mut credentials)
        .unwrap();
    (directory, vault, credentials)
}
fn update(id: usize, password: &str) -> TypedUpdate {
    TypedUpdate::from(EntryUpdate {
        target: Target::Id(id),
        update: EntryChanges::default(),
        password: Some(password.into()),
    })
}
fn typed(name: &str, url: Option<&str>) -> TypedEntry {
    TypedEntry {
        entry: PasswordEntry {
            name: name.into(),
            username: None,
            password: "synthetic-secret".into(),
            url: url.map(Into::into),
            notes: None,
            copy: false,
        },
        kind: ItemKind::Login,
        additional_urls: vec![],
        custom_fields: vec![],
        tags: vec![],
        favorite: false,
    }
}
fn hotp(counter: u64) -> String {
    format!("otpauth://hotp/Test?secret={SECRET}&counter={counter}")
}
fn reopen(vault: &Vault) -> Vault {
    let path = vault.store.path().expect("persistent fixture");
    persistence::lookup_vault_in(
        path.parent().unwrap(),
        &mut key(42),
        Some(path.file_name().unwrap().to_str().unwrap()),
    )
    .unwrap()
    .unwrap()
    .1
}

#[test]
fn missing_credentials_never_report_a_successful_persistent_write() {
    let (_dir, mut vault, _) = persisted();
    let before = vault.clone();
    assert!(matches!(
        vault.update_typed_entry_with_limit(update(1, "new"), &mut VaultCredentials::default(), 10),
        Err(VaultError::Locked)
    ));
    assert_eq!(vault, before);
    assert_eq!(reopen(&vault).data, before.data);
    let mut detached = Vault::default();
    assert!(write_vault(&detached, &mut credentials()).is_err());
    assert!(
        detached
            .add_entry(
                PasswordEntry {
                    name: "test".into(),
                    username: None,
                    password: "secret".into(),
                    url: None,
                    notes: None,
                    copy: false
                },
                &mut credentials()
            )
            .is_err()
    );
    assert!(detached.data.items.is_empty());
}
#[test]
fn explicit_memory_store_supports_pure_mutation_without_credentials() {
    let mut vault = Vault::memory();
    assert!(
        vault
            .add_entry(
                PasswordEntry {
                    name: "test".into(),
                    username: None,
                    password: "secret".into(),
                    url: None,
                    notes: None,
                    copy: false
                },
                &mut VaultCredentials::default()
            )
            .unwrap()
    );
    assert_eq!(vault.get_secret(&Target::Id(1)).unwrap().as_str(), "secret");
}
#[test]
fn stage_and_commit_keep_live_state_consistent_before_and_after_replacement() {
    let (dir, mut vault, mut credentials) = persisted();
    let old = fs::read(dir.path().join("test.enc")).unwrap();
    let before = vault.clone();
    let failed = persistence::with_write_fault(1, || {
        vault.update_typed_entry_with_limit(update(1, "after"), &mut credentials, 10)
    })
    .unwrap_err();
    assert!(!failed.committed());
    assert_eq!(vault, before);
    assert_eq!(fs::read(dir.path().join("test.enc")).unwrap(), old);
    let failed = persistence::with_write_fault(2, || {
        vault.update_typed_entry_with_limit(update(1, "after"), &mut credentials, 10)
    })
    .unwrap_err();
    assert!(failed.committed());
    assert_eq!(vault.get_secret(&Target::Id(1)).unwrap().as_str(), "after");
    assert_eq!(reopen(&vault).data, vault.data);
    assert_eq!(vault.revision(1), Some(2));
    assert_eq!(vault.vault_revision(), 1);
    write_vault(&vault, &mut credentials).unwrap();
    assert_eq!(reopen(&vault).data, vault.data);
}
#[test]
fn staging_panic_never_changes_the_live_aggregate() {
    let mut vault = memory();
    let before = vault.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), _> = vault.transaction(
            TransactionScope::Entry(1),
            &mut VaultCredentials::default(),
            |v| {
                v.item_mut(1).unwrap().entry.password = "changed".into();
                panic!("injected mutation panic")
            },
        );
    }));
    assert!(result.is_err());
    assert_eq!(vault, before);
}
#[test]
fn revisions_change_only_for_touched_items_and_real_changes() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    assert!(
        !vault
            .update_typed_entry_with_limit(update(1, "secret"), &mut key, 10)
            .unwrap()
    );
    assert_eq!(vault.vault_revision(), 0);
    assert_eq!(vault.revision(1), Some(1));
    vault
        .update_typed_entry_with_limit(update(1, "new"), &mut key, 10)
        .unwrap();
    assert_eq!(vault.revision(1), Some(2));
    assert_eq!(vault.revision(2), Some(1));
    assert_eq!(
        vault.target_revision(&Target::Name("first".into())),
        Some(2)
    );
}
#[test]
fn missing_targets_do_not_consume_ids_change_history_or_accept_private_notes() {
    let mut vault = memory();
    let before = vault.clone();
    let mut change = update(99, "discarded-secret");
    change.entry.update.notes = Some("discarded-notes".into());
    assert!(
        !vault
            .update_typed_entry_with_limit(change, &mut VaultCredentials::default(), 10)
            .unwrap()
    );
    assert!(
        !vault
            .delete_entry(Target::Id(99), &mut VaultCredentials::default())
            .unwrap()
    );
    assert!(vault.get_secret(&Target::Id(99)).is_err());
    assert_eq!(vault, before);
}
#[test]
fn complete_item_survives_trash_and_restore_and_is_wholly_purged() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    vault.set_totp(Target::Id(1), &hotp(3), &mut key).unwrap();
    vault.set_test_metadata(
        1,
        ItemKind::PaymentCard,
        vec!["https://account.example.com".into()],
        vec![CustomField {
            name: "pin".into(),
            value: "private-pin".into(),
            secret: true,
        }],
    );
    vault
        .update_typed_entry_with_limit(update(1, "new-secret"), &mut key, 10)
        .unwrap();
    let before = vault.item(1).unwrap().clone();
    vault.delete_entry(Target::Id(1), &mut key).unwrap();
    assert!(vault.get_secret(&Target::Id(1)).is_err());
    assert_eq!(vault.view_trash()[0].entry.entry.id, 1);
    assert!(vault.browser_login("https://example.com", 1).is_none());
    assert!(vault.restore_trashed(1, &mut key).unwrap());
    let after = vault.item(1).unwrap();
    assert_eq!(after.history, before.history);
    assert_eq!(after.authenticator, before.authenticator);
    assert_eq!(after.metadata, before.metadata);
    vault.delete_entry(Target::Id(1), &mut key).unwrap();
    assert!(vault.purge_trash(Some(1), &mut key).unwrap());
    assert!(vault.item(1).is_none());
    assert!(vault.item(2).is_some());
}
#[test]
fn trash_selection_uses_stable_ids_after_other_items_are_purged() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    for id in [1, 2] {
        vault.delete_entry(Target::Id(id), &mut key).unwrap();
    }
    vault.purge_trash(Some(1), &mut key).unwrap();
    assert!(vault.restore_trashed(2, &mut key).unwrap());
    assert_eq!(
        vault.get_secret(&Target::Id(2)).unwrap().as_str(),
        "other-secret"
    );
}
#[test]
fn stable_ids_are_never_reused_after_purge() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    vault.delete_entry(Target::Id(2), &mut key).unwrap();
    vault.purge_trash(None, &mut key).unwrap();
    vault
        .add_entry(
            PasswordEntry {
                name: "third".into(),
                username: None,
                password: "secret".into(),
                url: None,
                notes: None,
                copy: false,
            },
            &mut key,
        )
        .unwrap();
    assert!(vault.item(2).is_none());
    assert!(vault.item(3).is_some());
}
#[test]
fn history_limits_and_restore_preserve_exact_secret_bytes() {
    for limit in [0, 1, 3] {
        let mut vault = memory();
        let mut key = VaultCredentials::default();
        for password in ["one", "two", " exact\n\t "] {
            vault
                .update_typed_entry_with_limit(update(1, password), &mut key, limit)
                .unwrap();
        }
        assert_eq!(vault.item(1).unwrap().history.len(), limit);
        assert_eq!(
            vault.get_secret(&Target::Id(1)).unwrap().as_str(),
            " exact\n\t "
        );
        if limit > 0 {
            assert!(vault.restore_password(Target::Id(1), 1, &mut key).unwrap());
            assert_eq!(vault.get_secret(&Target::Id(1)).unwrap().as_str(), "two");
        } else {
            assert!(vault.restore_password(Target::Id(1), 1, &mut key).is_err());
        }
    }
}
#[test]
fn summaries_and_search_never_include_secret_fields_or_passwords() {
    let mut vault = memory();
    vault.set_test_metadata(
        1,
        ItemKind::Login,
        vec!["https://accounts.example.com".into()],
        vec![CustomField {
            name: "token".into(),
            value: "secret-token".into(),
            secret: true,
        }],
    );
    vault.item_mut(1).unwrap().entry.notes = Some("private note".into());
    let page = vault.management_list(SearchFilter::default()).unwrap();
    let encoded = serde_json::to_string(&page).unwrap();
    for secret in ["secret-token", "private note", "other-secret"] {
        assert!(!encoded.contains(secret));
    }
    let detail = vault.management_item(1, false).unwrap();
    assert_eq!(
        detail.urls,
        ["https://example.com", "https://accounts.example.com"]
    );
    assert_eq!(page.items[0].urls, detail.urls);
    assert_eq!(vault.item(1).unwrap().view().urls, detail.urls);
    assert!(detail.password.is_none());
    assert!(detail.fields[0].value.is_none());
    assert_eq!(
        vault.management_item(1, true).unwrap().password.unwrap(),
        "secret"
    );
    assert!(
        vault
            .management_list(SearchFilter {
                query: Some("secret-token".into()),
                ..Default::default()
            })
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        vault
            .management_list(SearchFilter {
                query: Some("accounts.example.com".into()),
                ..Default::default()
            })
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        vault
            .get_custom_field(&Target::Id(1), "TOKEN")
            .unwrap()
            .as_str(),
        "secret-token"
    );
}
#[test]
fn list_filters_type_authenticator_age_and_sorting_from_complete_items() {
    let mut vault = memory();
    vault.set_test_metadata(2, ItemKind::Identity, vec![], vec![]);
    vault.set_test_totp(1, SECRET);
    let views = vault
        .management_list(SearchFilter {
            list: ListOptions {
                kind: Some(ItemKind::Login),
                has_totp: Some(true),
                stale_days: Some(365),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(views.items.len(), 1);
    assert_eq!(views.items[0].id, 1);
    let ordered = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Id,
                descending: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ordered.items[0].id, 2);

    let first = vault.item_mut(1).unwrap();
    first.entry.name = "Zulu".into();
    first.entry.modified = "2030-01-01T00:00:00Z".into();
    first.metadata.password_changed = Some("2025-01-01T00:00:00Z".into());
    let second = vault.item_mut(2).unwrap();
    second.entry.name = "alpha".into();
    second.entry.created = "2021-01-01T00:00:00Z".into();
    second.entry.modified = "2022-01-01T00:00:00Z".into();
    // PasswordAge must use the explicit password-change date for one item
    // and fall back to creation time for the other.
    for (sort, ascending) in [
        (SortField::Id, vec![1, 2]),
        (SortField::Name, vec![2, 1]),
        (SortField::Created, vec![1, 2]),
        (SortField::Modified, vec![2, 1]),
        (SortField::PasswordAge, vec![2, 1]),
    ] {
        for descending in [false, true] {
            let page = vault
                .management_list(SearchFilter {
                    list: ListOptions {
                        sort,
                        descending,
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .unwrap();
            let mut expected = ascending.clone();
            if descending {
                expected.reverse();
            }
            assert_eq!(
                page.items.iter().map(|item| item.id).collect::<Vec<_>>(),
                expected
            );
        }
    }
}
#[test]
fn trash_retention_handles_canonical_dates_and_extreme_thresholds() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    for id in [1, 2] {
        vault.delete_entry(Target::Id(id), &mut key).unwrap();
    }
    vault.item_mut(1).unwrap().lifecycle = Lifecycle::Trashed {
        deleted_at: "2020-01-01T00:00:00Z".into(),
    };
    assert_eq!(vault.purge_expired_trash(u64::MAX, &mut key).unwrap(), 0);
    assert_eq!(vault.purge_expired_trash(365, &mut key).unwrap(), 1);
    assert!(vault.item(1).is_none());
    assert!(vault.item(2).is_some());
}
#[test]
fn hotp_matches_rfc_4226_and_advances_exactly_one_counter() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    vault.set_totp(Target::Id(1), &hotp(0), &mut key).unwrap();
    for (counter, code) in [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ]
    .into_iter()
    .enumerate()
    {
        let result = vault.current_otp(Target::Id(1), &mut key).unwrap();
        assert_eq!(result.code.as_str(), code);
        assert_eq!(result.counter, Some(counter as u64));
        assert!(result.expires_in.is_none());
    }
    assert!(vault.current_totp(Target::Id(1)).is_err());
}
#[test]
fn hotp_counter_tracks_commit_even_when_result_is_durability_error() {
    let (_dir, mut vault, mut key) = persisted();
    vault.set_totp(Target::Id(1), &hotp(0), &mut key).unwrap();
    for (fault, expected) in [(1, 0), (2, 1)] {
        let error =
            persistence::with_write_fault(fault, || vault.current_otp(Target::Id(1), &mut key))
                .err()
                .unwrap();
        assert_eq!(error.committed(), fault == 2);
        let config = &vault
            .item(1)
            .unwrap()
            .authenticator
            .as_ref()
            .unwrap()
            .configuration;
        assert!(config.ends_with(&format!("counter={expected}")));
        assert_eq!(reopen(&vault).data, vault.data);
    }
    assert_eq!(
        vault
            .current_otp(Target::Id(1), &mut key)
            .unwrap()
            .code
            .as_str(),
        "287082"
    );
}
#[test]
fn hotp_supports_u64_counters_and_refuses_overflow_without_returning_a_code() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    vault
        .set_totp(Target::Id(1), &hotp(u64::MAX - 1), &mut key)
        .unwrap();
    assert_eq!(
        vault.current_otp(Target::Id(1), &mut key).unwrap().counter,
        Some(u64::MAX - 1)
    );
    let before = vault.clone();
    assert!(vault.current_otp(Target::Id(1), &mut key).is_err());
    assert_eq!(vault, before);
}
#[test]
fn invalid_authenticator_inputs_never_modify_the_item() {
    let mut vault = memory();
    let before = vault.clone();
    for value in [
        "",
        "bad seed",
        "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=-1",
        "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=0&counter=1",
        "otpauth://hotp/x?secret=GEZD\nGNBVGY3TQOJQ&counter=1",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=6&digits=8",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=30&period=60",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA1&algorithm=SHA256",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&issuer=a&issuer=a",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&counter=1",
        "otpauth://user:password@totp/x?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp:443/x?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ#fragment",
        "otpauth://totp/x?secret=GEZD\nGNBVGY3TQOJQ",
        "otpauth://totp/?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&%73ecret=JBSWY3DPEHPK3PXP",
    ] {
        assert!(
            vault
                .set_totp(Target::Id(1), value, &mut VaultCredentials::default())
                .is_err(),
            "{value}"
        );
        assert_eq!(vault, before);
    }
}
#[test]
fn portable_round_trip_remaps_ids_and_keeps_typed_item_metadata_history_and_hotp() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("export.json");
    let mut source = memory();
    let mut key = VaultCredentials::default();
    source.set_test_metadata(
        1,
        ItemKind::Identity,
        vec!["https://accounts.example.com".into()],
        vec![CustomField {
            name: "pin".into(),
            value: "1234".into(),
            secret: true,
        }],
    );
    source.set_totp(Target::Id(1), &hotp(7), &mut key).unwrap();
    source
        .update_typed_entry_with_limit(update(1, "changed"), &mut key, 10)
        .unwrap();
    let mut organize = TypedUpdate::from(EntryUpdate {
        target: Target::Id(1),
        update: EntryChanges::default(),
        password: None,
    });
    organize.add_tags = vec!["Travel".into()];
    organize.favorite = Some(true);
    source
        .update_typed_entry_with_limit(organize, &mut key, 10)
        .unwrap();
    source
        .add_attachment(
            &Target::Id(1),
            "passport.png",
            Zeroizing::new(vec![0, 159, 146, 150, 255]),
            &mut key,
        )
        .unwrap();
    source.export(path.display().to_string(), false).unwrap();
    let mut destination = Vault::from_entries(vec![entry(42, "existing", "existing-secret")], None);
    let report = destination
        .import_with_options(
            path.display().to_string(),
            ConflictPolicy::Skip,
            false,
            None,
            10,
            &mut key,
        )
        .unwrap();
    assert_eq!(report.added, 2);
    let imported = destination.item(43).unwrap();
    assert_eq!(imported.entry.name, "first");
    assert_eq!(imported.metadata, source.item(1).unwrap().metadata);
    assert_eq!(imported.history, source.item(1).unwrap().history);
    assert_eq!(
        imported.authenticator,
        source.item(1).unwrap().authenticator
    );
    assert_eq!(imported.attachments, source.item(1).unwrap().attachments);
    assert_eq!(imported.metadata.tags, ["Travel"]);
    assert!(imported.metadata.favorite);
}
#[test]
fn import_preview_conflicts_and_same_batch_replacements_share_a_plan() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("input.json");
    fs::write(&path,r#"[{"name":"third","username":"x","password":"one"},{"name":"third","username":"x","password":"two"}]"#).unwrap();
    let mut vault = memory();
    let before = vault.clone();
    let mut key = VaultCredentials::default();
    let preview = vault
        .import_with_options(
            path.display().to_string(),
            ConflictPolicy::Replace,
            true,
            None,
            10,
            &mut key,
        )
        .unwrap();
    assert_eq!(vault, before);
    let report = vault
        .import_with_options(
            path.display().to_string(),
            ConflictPolicy::Replace,
            false,
            None,
            10,
            &mut key,
        )
        .unwrap();
    assert_eq!(
        (report.added, report.replaced),
        (preview.added, preview.replaced)
    );
    assert_eq!((report.added, report.replaced), (1, 1));
    assert_eq!(vault.item(3).unwrap().entry.password, "two");
}

#[test]
fn keep_both_imports_fill_suffix_gaps_and_keep_username_namespaces_independent() {
    let mut vault = Vault::from_entries(
        vec![
            entry(1, "same", "original"),
            entry(2, "same (imported 2)", "original"),
            entry(3, "same (imported 4)", "original"),
        ],
        None,
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("duplicates.json");
    let mut records = vec![json!({"name":"same", "username":"bob", "password":"other"})];
    records.extend((0..128).map(|_| json!({"name":"same", "username":"alice", "password":"copy", "url":"https://example.com"})));
    records.push(records[0].clone());
    fs::write(&path, serde_json::to_vec(&records).unwrap()).unwrap();
    let import = |vault: &mut Vault, preview| {
        vault
            .import_with_options(
                path.display().to_string(),
                ConflictPolicy::KeepBoth,
                preview,
                None,
                10,
                &mut VaultCredentials::default(),
            )
            .unwrap()
    };
    let preview = import(&mut vault, true);
    let report = import(&mut vault, false);
    assert_eq!(
        (preview.added, preview.renamed),
        (report.added, report.renamed)
    );
    assert_eq!((report.added, report.renamed), (130, 129));
    assert_eq!(vault.item(5).unwrap().entry.name, "same (imported)");
    assert_eq!(vault.item(6).unwrap().entry.name, "same (imported 3)");
    assert_eq!(vault.item(7).unwrap().entry.name, "same (imported 5)");
    assert_eq!(vault.item(133).unwrap().entry.name, "same (imported)");
    assert_eq!(
        vault.item(133).unwrap().entry.username.as_deref(),
        Some("bob")
    );
}

#[test]
fn cached_strength_tracks_committed_passwords_and_is_not_persisted() {
    let (_dir, mut vault, mut key) = persisted();
    let before = persistence::encode_document(&vault.data, None).unwrap();
    let weak = vault.item(1).unwrap().password_score();
    assert!(weak <= zxcvbn::Score::Two);
    assert_eq!(
        *before,
        *persistence::encode_document(&vault.data, None).unwrap()
    );
    let strong = "Zu7!kR9$xP2&vN5@qL8#";
    persistence::with_write_fault(1, || {
        assert!(
            vault
                .update_typed_entry_with_limit(update(1, strong), &mut key, 10)
                .is_err()
        );
    });
    assert_eq!(vault.item(1).unwrap().password_score(), weak);
    vault
        .update_typed_entry_with_limit(update(1, strong), &mut key, 10)
        .unwrap();
    assert!(vault.item(1).unwrap().password_score() > zxcvbn::Score::Two);
    let reopened = reopen(&vault);
    assert!(reopened.item(1).unwrap().strength.0.get().is_none());
    assert!(reopened.item(1).unwrap().password_score() > zxcvbn::Score::Two);
}

#[test]
fn normalized_search_preserves_unicode_and_combined_field_filters() {
    let mut record = entry(1, "ÉCOLE", "private-password");
    record.username = Some("ÜSER".into());
    record.notes = Some("ÖFFENTLICH".into());
    let mut vault = Vault::from_entries(vec![record], None);
    vault
        .item_mut(1)
        .unwrap()
        .metadata
        .additional_urls
        .push("https://other.example/École".into());
    let filter = SearchFilter {
        query: Some("école".into()),
        name: Some("école".into()),
        username: Some("üser".into()),
        url: Some("OTHER.EXAMPLE/école".into()),
        notes: Some("öffentlich".into()),
        ..Default::default()
    };
    assert_eq!(vault.management_list(filter).unwrap().items.len(), 1);
    // Byte searching must keep the existing Unicode normalization and field
    // boundaries, including empty and longer-than-field needles.
    for (query, matches) in [
        ("", true),
        ("ÉCOLE", true),
        ("ÜS", true),
        ("ÖFFENTLICH", true),
        ("écoleüser", false),
        ("\0", false),
        ("école account with a much longer name", false),
    ] {
        assert_eq!(
            vault
                .management_list(SearchFilter {
                    query: Some(query.into()),
                    ..Default::default()
                })
                .unwrap()
                .total,
            usize::from(matches),
            "query {query:?}",
        );
    }
    assert!(
        vault
            .management_list(SearchFilter {
                query: Some("private-password".into()),
                ..Default::default()
            })
            .unwrap()
            .items
            .is_empty()
    );
}
#[test]
fn rejected_imports_leave_live_state_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let invalid = directory.path().join("bad.json");
    fs::write(
        &invalid,
        r#"[{"name":"valid","password":"one"},{"password":"missing-name"}]"#,
    )
    .unwrap();
    // A sparse file over the limit is refused by its size, before it is read or parsed.
    let oversize = directory.path().join("oversize.json");
    fs::File::create(&oversize)
        .unwrap()
        .set_len(MAX_IMPORT_BYTES + 1)
        .unwrap();
    for (case, path, message) in [
        ("one invalid entry", &invalid, ""),
        ("oversize file", &oversize, "MiB limit"),
    ] {
        let mut vault = memory();
        let before = vault.clone();
        let error = vault
            .import_with_options(
                path.display().to_string(),
                ConflictPolicy::Skip,
                false,
                None,
                10,
                &mut VaultCredentials::default(),
            )
            .unwrap_err();
        assert!(error.to_string().contains(message), "{case}: {error}");
        assert_eq!(vault, before, "{case}");
    }
}
#[test]
fn json_and_csv_exports_refuse_clobber_and_round_trip_exact_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let mut vault = memory();
    vault.item_mut(1).unwrap().entry.password = " exact\n\t ".into();
    vault.item_mut(1).unwrap().entry.notes = Some("multiline\nnotes".into());
    for format in ["json", "csv"] {
        let path = directory.path().join(format!("export.{format}"));
        vault.export(path.display().to_string(), false).unwrap();
        assert!(vault.export(path.display().to_string(), false).is_err());
        if format == "json" {
            let json: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(json["items"][0]["password"], " exact\n\t ");
        }
        let mut target = Vault::memory();
        target
            .import_with_options(
                path.display().to_string(),
                ConflictPolicy::Skip,
                false,
                None,
                10,
                &mut VaultCredentials::default(),
            )
            .unwrap();
        assert_eq!(
            target.item(1).unwrap().entry.password,
            vault.item(1).unwrap().entry.password,
            "{format}"
        );
        assert_eq!(
            target.item(1).unwrap().entry.notes,
            vault.item(1).unwrap().entry.notes,
            "{format}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{format}"
            );
        }
    }
}
#[test]
fn browser_listings_page_by_bytes_search_every_match_and_refuse_stale_cursors() {
    use crate::types::{BrowserItemQuery, SummaryField};
    use crate::vault::browser::{BROWSER_PAGE_BYTES, LISTING_CHANGED};
    // Names of four-byte characters, as long as a listing shows, make the
    // byte bound, not the item cap, end each page.
    let long = "\u{1F600}".repeat(300);
    let entries = (1..=300)
        .map(|id| entry(id, &format!("{id:04}{long}"), "secret"))
        .collect();
    let mut vault = Vault::from_entries(entries, None);
    let site = BrowserItemQuery {
        origin: Some("https://example.com".into()),
        ..Default::default()
    };
    let (mut seen, mut cursor, mut pages) = (Vec::new(), None, Vec::new());
    loop {
        let page = vault
            .browser_items(&BrowserItemQuery {
                cursor: cursor.clone(),
                ..site.clone()
            })
            .unwrap();
        assert_eq!(page.total, 300);
        let bytes: usize = page
            .items
            .iter()
            .map(|item| serde_json::to_vec(item).unwrap().len() + 1)
            .sum();
        assert!(bytes <= BROWSER_PAGE_BYTES, "{bytes}");
        seen.extend(page.items.iter().map(|item| item.id));
        pages.push(page.cursor.clone());
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert!(pages.len() > 1, "300 long summaries need several pages");
    seen.sort_unstable();
    assert_eq!(
        seen,
        (1..=300).collect::<Vec<_>>(),
        "every match exactly once"
    );

    // Search covers the whole matching set, not the loaded page.
    let found = vault
        .browser_items(&BrowserItemQuery {
            search: "0299".into(),
            ..site.clone()
        })
        .unwrap();
    assert_eq!(
        (found.total, found.items[0].id, found.cursor),
        (1, 299, None)
    );
    // A projection leaves out what the caller does not show.
    let slim = vault
        .browser_items(&BrowserItemQuery {
            search: "0001".into(),
            fields: vec![SummaryField::Username],
            ..site.clone()
        })
        .unwrap();
    assert_eq!(slim.items[0].username.as_deref(), Some("alice"));
    assert!(slim.items[0].urls.is_empty());

    let cursor = pages[0].clone().unwrap();
    let continued = |vault: &mut Vault, query: &BrowserItemQuery, cursor: &str| {
        vault.browser_items(&BrowserItemQuery {
            cursor: Some(cursor.into()),
            ..query.clone()
        })
    };
    assert!(continued(&mut vault, &site, &cursor).is_ok());
    let stale = |result: Result<ItemPage, VaultError>| matches!(result, Err(VaultError::Conflict(message)) if message == LISTING_CHANGED);
    // A cursor belongs to its query and offset.
    let (offset, mac) = cursor.split_once('.').unwrap();
    let moved = format!("{:x}.{mac}", usize::from_str_radix(offset, 16).unwrap() + 1);
    assert!(stale(continued(&mut vault, &site, &moved)));
    let other = BrowserItemQuery {
        search: "alice".into(),
        ..site.clone()
    };
    assert!(stale(continued(&mut vault, &other, &cursor)));
    assert!(stale(continued(&mut vault, &site, "zz.00")));
    // A new unlock session loads the vault with a fresh key.
    let issued = vault.metadata.listing_key.take();
    assert!(stale(continued(&mut vault, &site, &cursor)));
    vault.metadata.listing_key = issued;
    assert!(continued(&mut vault, &site, &cursor).is_ok());
    // Any change to the vault ends every listing.
    let mut key = VaultCredentials::default();
    assert!(
        vault
            .add_typed_entry(typed("Added", None), &mut key)
            .unwrap()
    );
    assert!(stale(continued(&mut vault, &site, &cursor)));

    // Without a site, the browser sees only payment cards and identities.
    vault.set_test_metadata(2, ItemKind::PaymentCard, vec![], vec![]);
    let cards = vault
        .browser_items(&BrowserItemQuery {
            kind: Some(ItemKind::PaymentCard),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        cards.items.iter().map(|item| item.id).collect::<Vec<_>>(),
        [2]
    );
    assert!(cards.truncated, "the card's long name is a preview");
    let short = Vault::from_entries(vec![entry(1, "Short", "secret")], None)
        .browser_items(&site)
        .unwrap();
    assert!(!short.truncated, "nothing was cut");
    assert!(matches!(
        vault.browser_items(&BrowserItemQuery {
            kind: Some(ItemKind::Login),
            ..Default::default()
        }),
        Err(VaultError::Validation(_))
    ));
    assert_eq!(
        vault
            .browser_items(&BrowserItemQuery::default())
            .unwrap()
            .total,
        1
    );
}
#[test]
fn browser_listings_show_bounded_previews_of_oversized_imported_values() {
    use crate::types::{BrowserItemQuery, SummaryField};
    use crate::vault::browser::{BROWSER_LIST_VALUES, BROWSER_PAGE_BYTES, BROWSER_TEXT_CHARS};
    // Imported values past both the page cap and the browser's 1 MiB limit.
    let huge = |tail: String| format!("{}{tail}", "u".repeat(1024 * 1024));
    let entries = (1..=3)
        .map(|id| VaultEntry {
            username: Some(huge(format!("user{id}"))),
            ..entry(id, &huge(format!("name{id}")), "secret")
        })
        .collect();
    let mut vault = Vault::from_entries(entries, None);
    let urls = (0..100)
        .map(|n| format!("https://example.com/{n}"))
        .collect();
    vault.set_test_metadata(2, ItemKind::Login, urls, vec![]);
    for fields in [vec![SummaryField::Username], vec![]] {
        let query = BrowserItemQuery {
            origin: Some("https://example.com".into()),
            fields,
            ..Default::default()
        };
        let (mut seen, mut cursor) = (Vec::new(), None);
        loop {
            let page = vault
                .browser_items(&BrowserItemQuery {
                    cursor: cursor.clone(),
                    ..query.clone()
                })
                .unwrap();
            assert!(!page.items.is_empty(), "every page makes progress");
            let bytes = serde_json::to_vec(&page.items).unwrap().len();
            assert!(bytes <= BROWSER_PAGE_BYTES, "{bytes}");
            // The page says its summaries are previews, so a client knows a
            // search over them would miss what was cut.
            assert!(page.truncated);
            for item in &page.items {
                assert_eq!(item.name.chars().count(), BROWSER_TEXT_CHARS + 1);
                let username = item.username.as_deref().unwrap();
                assert_eq!(username, format!("{}…", "u".repeat(BROWSER_TEXT_CHARS)));
                assert!(item.urls.len() <= BROWSER_LIST_VALUES);
                // IDs and revisions stay exact.
                assert_eq!(item.revision, vault.item(item.id).unwrap().revision);
            }
            seen.extend(page.items.iter().map(|item| item.id));
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, [1, 2, 3]);
        // Searches read the whole value, past what the listing shows.
        let found = vault
            .browser_items(&BrowserItemQuery {
                search: "user2".into(),
                ..query
            })
            .unwrap();
        assert_eq!(
            found.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            [2]
        );
    }
}
#[test]
fn browser_login_selection_and_typed_autofill_are_separate_and_secret_scoped() {
    let mut vault = memory();
    vault.set_test_metadata(2, ItemKind::PaymentCard, vec![], vec![]);
    assert_eq!(vault.browser_logins("https://example.com").len(), 1);
    assert!(vault.browser_login("https://example.com", 2).is_none());
    assert!(vault.browser_login("https://other.example", 1).is_none());
    assert_eq!(
        vault
            .browser_login("https://example.com", 1)
            .unwrap()
            .password,
        "secret"
    );
    assert_eq!(vault.browser_autofill().len(), 1);
    assert!(vault.browser_autofill_item(1).is_none());
    let card = vault.browser_autofill_item(2).unwrap();
    assert_eq!(card.values["cc-number"], "other-secret");
    // Only computed fill values cross to the browser, never raw custom fields.
    assert!(
        card.values
            .keys()
            .all(|role| { pm_contracts::autofill::CARD_ROLES.contains(&role.as_str()) })
    );
}
#[test]
fn login_save_review_matches_site_username_and_password_without_releasing_secrets() {
    let vault = memory();
    let saved = |domain: &str, username: &str, password: &str| {
        vault
            .browser_login_save_review(domain, username, password)
            .already_saved
            .map(|summary| summary.id)
    };
    assert_eq!(saved("https://example.com", "alice", "secret"), Some(1));
    // Sites treat emails and usernames case-insensitively and trim them.
    assert_eq!(
        saved("https://example.com", " ALICE ", "other-secret"),
        Some(2)
    );
    // A password-only step matches on the password alone.
    assert_eq!(saved("https://example.com", "", "secret"), Some(1));
    assert_eq!(saved("https://example.com", "alice", "changed"), None);
    assert_eq!(saved("https://example.com", "bob", "secret"), None);
    assert_eq!(saved("https://example.com", "alice", "Secret"), None);
    assert_eq!(saved("https://other.example", "alice", "secret"), None);
    assert_eq!(saved("not a url", "alice", "secret"), None);
    let review = vault.browser_login_save_review("https://example.com", "alice", "secret");
    // Metadata only: the serialized review carries no saved password.
    let json = serde_json::to_string(&review).unwrap();
    assert!(!json.contains("secret\"") && !json.contains("other-secret"));
    assert!(json.contains("\"alreadySaved\"") && json.contains("\"preferUpdate\""));
}
#[test]
fn login_save_review_picks_the_update_target_from_one_rule() {
    let mut bob = entry(2, "work", "work-secret");
    bob.username = Some("Bob@Example.com".into());
    let mut solo = entry(3, "solo", "solo-secret");
    solo.url = Some("https://solo.example".into());
    let vault = Vault::from_entries(vec![entry(1, "home", "secret"), bob, solo], None);
    let review = |domain: &str, username: &str| {
        let review = vault.browser_login_save_review(domain, username, "new-secret");
        assert!(review.already_saved.is_none());
        (
            review.candidates.iter().map(|c| c.id).collect::<Vec<_>>(),
            review.username_matches,
            review.target.map(|t| (t.id, t.username)),
            review.prefer_update,
        )
    };
    // The captured username matches a saved one regardless of case and space,
    // and that login is the target even when it is not listed first.
    assert_eq!(
        review("https://example.com", " bob@example.COM "),
        (
            vec![1, 2],
            vec![2],
            Some((2, Some("Bob@Example.com".into()))),
            false
        )
    );
    // No saved username matches: the first login is offered for update.
    let (_, matches, target, prefer) = review("https://example.com", "carol");
    assert!(matches.is_empty() && !prefer);
    assert_eq!(target.map(|t| t.0), Some(1));
    // No username and several logins: nothing is preferred.
    let (_, matches, target, prefer) = review("https://example.com", "  ");
    assert!(matches.is_empty() && !prefer);
    assert_eq!(target.map(|t| t.0), Some(1));
    // A change-password form for a site with exactly one login.
    let (candidates, _, target, prefer) = review("https://solo.example", "");
    assert_eq!(
        (candidates, target.map(|t| t.0), prefer),
        (vec![3], Some(3), true)
    );
    // A captured username never prefers updating, even for one login.
    assert!(!review("https://solo.example", "alice").3);
    // A new site: nothing to update.
    assert_eq!(
        review("https://new.example", "alice"),
        (vec![], vec![], None, false)
    );
}
#[test]
fn validated_timestamp_and_nonzero_fixed_width_identity_reject_invalid_documents() {
    assert!(serde_json::from_str::<Timestamp>("\"yesterday\"").is_err());
    assert!(serde_json::from_str::<ItemId>("0").is_err());
    assert!(serde_json::from_str::<ItemId>(&u64::MAX.to_string()).is_err());
    let id: ItemId = serde_json::from_str(&MAX_ITEM_ID.to_string()).unwrap();
    assert_eq!(u64::from(id), MAX_ITEM_ID);
    assert_eq!(
        Timestamp::parse("2020-01-01T01:00:00+01:00").unwrap(),
        Timestamp::parse("2020-01-01T00:00:00Z").unwrap()
    );
}
#[test]
fn native_document_has_independent_schema_and_no_runtime_keys_or_paths() {
    let mut vault = memory();
    vault.metadata.filename = "runtime-only.enc".into();
    vault.metadata.duo_session = Some([37; 32]);
    let bytes = persistence::encode_document(&vault.data, None).unwrap();
    let json: serde_json::Value = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(json["schema_version"], 3);
    assert!(json.get("vault_id").is_some());
    for key in ["filename", "duo_session", "review_key", "keypass"] {
        assert!(!format!("{json:?}").contains(key));
    }
    assert_eq!(persistence::decode_document(&bytes).unwrap(), vault.data);
}
#[test]
fn organization_round_trips_without_changing_the_document_schema() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    let mut entry = typed("Organized", None);
    entry.tags = vec![" Work ".into(), "work".into(), "Finance  Team".into()];
    entry.favorite = true;
    assert!(vault.add_typed_entry(entry, &mut key).unwrap());
    let id = vault
        .entry_id(&Target::Name("Organized".into()))
        .unwrap()
        .unwrap();
    assert_eq!(vault.metadata(id).unwrap().tags, ["Work", "Finance Team"]);
    let bytes = persistence::encode_document(&vault.data, None).unwrap();
    let json: serde_json::Value = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(json["schema_version"], 3);
    assert_eq!(persistence::decode_document(&bytes).unwrap(), vault.data);

    // Removing organization keeps the current schema.
    let mut change = TypedUpdate::from(EntryUpdate {
        target: Target::Id(id),
        update: EntryChanges::default(),
        password: None,
    });
    change.clear_tags = true;
    change.favorite = Some(false);
    assert!(
        vault
            .update_typed_entry_with_limit(change, &mut key, 10)
            .unwrap()
    );
    let bytes = persistence::encode_document(&vault.data, None).unwrap();
    let json: serde_json::Value = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(json["schema_version"], 3);
}
#[test]
fn tag_edits_filter_and_search() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    for (name, tags, favorite) in [
        ("Alpha", vec!["Work", "Cloud"], true),
        ("Beta", vec!["work"], false),
        ("Gamma", vec![], false),
    ] {
        let mut entry = typed(name, None);
        entry.tags = tags.into_iter().map(Into::into).collect();
        entry.favorite = favorite;
        assert!(vault.add_typed_entry(entry, &mut key).unwrap());
    }
    let names = |vault: &Vault, list: ListOptions, query: Option<&str>| {
        vault
            .management_list(SearchFilter {
                query: query.map(Into::into),
                list,
                ..SearchFilter::default()
            })
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.name)
            .collect::<Vec<_>>()
    };
    let tagged = |tags: &[&str]| ListOptions {
        tags: tags.iter().map(|t| (*t).into()).collect(),
        ..ListOptions::default()
    };
    assert_eq!(names(&vault, tagged(&["WORK"]), None), ["Alpha", "Beta"]);
    assert_eq!(names(&vault, tagged(&["work", "cloud"]), None), ["Alpha"]);
    let favorites = ListOptions {
        favorite: Some(true),
        ..ListOptions::default()
    };
    assert_eq!(names(&vault, favorites, None), ["Alpha"]);
    assert_eq!(
        names(&vault, ListOptions::default(), Some("clou")),
        ["Alpha"]
    );

    let beta = vault
        .entry_id(&Target::Name("Beta".into()))
        .unwrap()
        .unwrap();
    let mut change = TypedUpdate::from(EntryUpdate {
        target: Target::Id(beta),
        update: EntryChanges::default(),
        password: None,
    });
    change.remove_tags = vec![" WORK ".into()];
    change.add_tags = vec!["Home".into(), "home".into()];
    assert!(
        vault
            .update_typed_entry_with_limit(change, &mut key, 10)
            .unwrap()
    );
    assert_eq!(vault.management_item(beta, false).unwrap().tags, ["Home"]);

    for bad in [
        "",
        "a,b",
        "x\u{7}",
        &"t".repeat(item_rules::MAX_TAG_BYTES + 1),
    ] {
        let mut entry = typed("Invalid", None);
        entry.tags = vec![bad.into()];
        assert!(vault.add_typed_entry(entry, &mut key).is_err(), "{bad:?}");
    }
    let mut entry = typed("Too many", None);
    entry.tags = (0..=item_rules::MAX_TAGS)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(vault.add_typed_entry(entry, &mut key).is_err());
}

proptest! {
    #[test]
    fn arbitrary_import_documents_never_panic(contents in ".{0,4096}") {let _=import_json(&contents,"fuzz.json");let _=import_csv(&contents,"fuzz.csv");}
    #[test]
    fn arbitrary_url_inputs_never_panic(value in ".{0,2048}") {let _=hostname(&value);let _=hosts_match(&value,&value);let _=memory().browser_logins(&value);}
}
#[test]
fn browser_credentials_are_bound_to_normalized_origins() {
    for (saved, requested, expected) in [
        ("other.com", "example.com", false),
        ("https://notexample.com/login", "example.com", false),
        ("HTTPS://Example.COM:443/login", "example.com", true),
        ("https://example.com/login", "http://example.com", false),
        ("https://example.com/login", "https://example.com", true),
        ("example.com", "http://example.com", false),
        ("http://example.com", "https://example.com", false),
        ("example.com", "login.example.com", false),
        ("mail.example.com", "example.com", false),
        ("*.example.com", "login.example.com", true),
        ("*.example.com", "mail.example.com", true),
        ("*.example.com", "example.com", false),
        ("*.github.io", "attacker.github.io", false),
        (
            "https://example.com:8443/login",
            "https://example.com:9443",
            false,
        ),
        (
            "https://example.com:8443/login",
            "https://example.com",
            false,
        ),
        (
            "https://example.com:8443/login",
            "https://example.com:8443",
            true,
        ),
        ("https://example.com:443/login", "https://EXAMPLE.com", true),
        ("example.com", "https://example.com:9443", false),
        ("http://example.com:80", "https://example.com", false),
        ("http://example.com:80", "http://example.com", true),
        ("https://[::1]:8443", "https://[::1]:9443", false),
        ("https://[::1]:8443", "https://[::1]:8443", true),
        ("https://éxample.com", "https://xn--xample-9ua.com", true),
        (
            "https://*.example.com:8443",
            "https://login.example.com:8443",
            true,
        ),
        (
            "https://*.example.com:8443",
            "https://login.example.com:9443",
            false,
        ),
        ("*.github.io", "https://attacker.github.io", false),
        (
            r"https://trusted.example\@attacker.example/login",
            "https://attacker.example",
            false,
        ),
        (
            r"https://trusted.example\@attacker.example/login",
            "https://trusted.example",
            false,
        ),
        (
            "https://user@attacker.example",
            "https://attacker.example",
            false,
        ),
        (
            "https://trusted.example\t@attacker.example",
            "https://attacker.example",
            false,
        ),
        (
            "https://trusted.example\n@attacker.example",
            "https://attacker.example",
            false,
        ),
        ("ftp://example.com", "https://example.com", false),
        ("https://example.com:70000", "https://example.com", false),
        ("https://example.com", "https://*.example.com", false),
    ] {
        let vault = Vault::from_entries(
            vec![VaultEntry {
                id: 2,
                password: "synthetic-secret".into(),
                url: Some(saved.into()),
                ..Default::default()
            }],
            None,
        );
        assert_eq!(
            hosts_match(saved, requested),
            expected,
            "{saved:?} -> {requested:?}"
        );
        assert_eq!(
            vault.browser_login(requested, 2).is_some(),
            expected,
            "selection: {saved:?} -> {requested:?}"
        );
        assert_eq!(
            vault.browser_logins(requested).len(),
            usize::from(expected),
            "summaries: {saved:?} -> {requested:?}"
        );
    }
}
#[test]
fn totp_matches_rfc_6238_sha1_vectors() {
    let raw = "GEZD GNBV-GY3TQOJQ GEZDGNBVGY3TQOJQ";
    let (normalized, bits) = normalize_totp_configuration(raw).unwrap();
    assert_eq!(normalized, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(bits, 160);
    let totp = parse_totp_configuration(&normalized).unwrap();
    assert_eq!(totp.generate(59).to_string(), "287082");

    let uri = "otpauth://totp/RFC?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";
    let totp = parse_totp_configuration(uri).unwrap();
    assert_eq!(totp.generate(59).to_string(), "94287082");
}

#[test]
fn totp_accepts_github_compatible_80_bit_secrets() {
    let github_secret = "GEZDGNBVGY3TQOJQ";
    let (normalized, bits) = normalize_totp_configuration(github_secret).unwrap();
    assert_eq!(bits, 80);
    let raw_totp = parse_totp_configuration(&normalized).unwrap();

    let uri = format!(
        "otpauth://totp/GitHub:test?secret={github_secret}&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
    );
    let (normalized_uri, uri_bits) = normalize_totp_configuration(&uri).unwrap();
    assert_eq!(uri_bits, 80);
    let uri_totp = parse_totp_configuration(&normalized_uri).unwrap();
    assert_eq!(raw_totp.generate(59), uri_totp.generate(59));

    assert!(normalize_totp_configuration("GEZDGNBVGY3TQ").is_err());
}

#[test]
fn login_imports_preserve_fields_and_credential_bytes() {
    for (case, username, password) in [
        ("ordinary", "alice", "secret"),
        ("padded password", "alice", " padded-secret \t"),
        ("whitespace password", "alice", " \t "),
        ("empty password", "alice", ""),
        ("padded username", " alice ", "synthetic-secret"),
        ("tabbed username", "\taccount\t", "synthetic-secret"),
        ("whitespace username", " \t ", "synthetic-secret"),
    ] {
        let mut writer = csv::Writer::from_writer(Vec::new());
        writer
            .write_record(["name", "url", "username", "password", "note"])
            .unwrap();
        writer
            .write_record([
                "Example",
                "https://example.com/login",
                username,
                password,
                "personal",
            ])
            .unwrap();
        let csv = String::from_utf8(writer.into_inner().unwrap()).unwrap();
        for (format, document) in [
            ("chrome.csv", csv),
            (
                "bitwarden.json",
                json!({ "items": [{
                "type": 1, "name": "Example", "notes": "personal",
                "login": { "username": username, "password": password,
                    "uris": [{ "uri": "https://example.com/login" }] }
            }] })
                .to_string(),
            ),
            (
                "flat.json",
                json!([{
                    "name": "Example", "notes": "personal", "username": username,
                    "password": password, "url": "https://example.com/login"
                }])
                .to_string(),
            ),
            (
                "login-alias.json",
                json!([{
                    "name": "Example", "notes": "personal", "login": username,
                    "password": password, "url": "https://example.com/login"
                }])
                .to_string(),
            ),
        ] {
            let imported = if format.ends_with(".csv") {
                import_csv(&document, format)
            } else {
                import_json(&document, format)
            }
            .unwrap_or_else(|error| panic!("{format}, {case}: {error}"));
            assert_eq!(imported.len(), 1, "{format}, {case}");
            let entry = &imported[0].entry;
            assert_eq!(entry.name, "Example", "{format}, {case}");
            assert_eq!(
                entry.username.as_deref(),
                Some(username),
                "{format}, {case}"
            );
            assert_eq!(entry.password, password, "{format}, {case}");
            assert_eq!(
                entry.notes.as_ref().map(|s| s.as_str()),
                Some("personal"),
                "{format}, {case}"
            );
            assert_eq!(
                entry.url.as_deref(),
                Some("https://example.com/login"),
                "{format}, {case}"
            );
        }
    }
    assert!(import_csv("name,username\nExample,alice\n", "missing.csv").is_err());
    for (case, document) in [
        ("missing", r#"[{"name":"Example"}]"#),
        ("null", r#"[{"name":"Example","password":null}]"#),
    ] {
        assert!(
            import_json(document, "invalid.json").is_err(),
            "{case} password"
        );
    }
}

#[test]
fn malformed_external_dates_report_loss_while_portable_and_native_dates_are_strict() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("external.json");
    fs::write(
        &input,
        r#"[{"name":"test","password":"secret","created":"yesterday","modified":"unknown"}]"#,
    )
    .unwrap();
    let mut imported = Vault::memory();
    let report = imported
        .import_with_options(
            input.display().to_string(),
            ConflictPolicy::Skip,
            false,
            None,
            10,
            &mut VaultCredentials::default(),
        )
        .unwrap();
    assert_eq!(report.loss_count, 2);
    assert!(!report.losses.join(" ").contains("secret"));
    assert!(Timestamp::parse(&imported.item(1).unwrap().entry.created).is_ok());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("portable.json");
    memory().export(path.display().to_string(), false).unwrap();
    let mut document: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    document["items"][0]["created"] = "yesterday".into();
    assert!(import_json(&document.to_string(), "portable.json").is_err());
}
#[test]
fn identity_and_revision_exhaustion_leave_live_state_unchanged() {
    let mut vault = memory();
    vault.data.next_item_id = MAX_ITEM_ID + 1;
    let before = vault.clone();
    assert!(
        vault
            .add_entry(
                PasswordEntry {
                    name: "new".into(),
                    username: None,
                    password: "secret".into(),
                    url: None,
                    notes: None,
                    copy: false
                },
                &mut VaultCredentials::default()
            )
            .is_err()
    );
    assert_eq!(vault, before);
    vault.data.revision = MAX_ITEM_ID;
    let before = vault.clone();
    assert!(
        vault
            .update_typed_entry_with_limit(update(1, "new"), &mut VaultCredentials::default(), 10)
            .is_err()
    );
    assert_eq!(vault, before);
    vault.data.revision = 0;
    vault.item_mut(1).unwrap().revision = MAX_ITEM_ID;
    let before = vault.clone();
    assert!(
        vault
            .update_typed_entry_with_limit(update(1, "new"), &mut VaultCredentials::default(), 10)
            .is_err()
    );
    assert_eq!(vault, before);
}
#[test]
fn typed_totp_has_correct_lifetime_without_mutating_any_revision() {
    let mut vault = memory();
    let mut key = VaultCredentials::default();
    for period in [30, 60] {
        vault
            .set_totp(
                Target::Id(1),
                &format!("otpauth://totp/Test?secret={SECRET}&period={period}"),
                &mut key,
            )
            .unwrap();
        let before = vault.clone();
        for (timestamp, code, ttl) in [
            (0, "755224", period),
            (period - 1, "755224", 1),
            (period, "287082", period),
            (period + 10, "287082", period - 10),
            (period * 2, "359152", period),
        ] {
            assert_eq!(
                vault.totp_at(&Target::Id(1), timestamp).unwrap(),
                (code.into(), ttl)
            );
        }
        assert_eq!(vault, before);
    }
}

#[test]
fn csv_export_refuses_formula_cells_without_altering_json_or_existing_files() {
    let directory = tempfile::tempdir().unwrap();
    let csv = directory.path().join("export.csv");
    let json = directory.path().join("export.json");
    let prefixes = [
        "=",
        "+",
        "-",
        "@",
        "\t",
        "\r",
        "\n",
        "＝",
        "＋",
        "－",
        "＠",
        "  =",
        "\u{feff}=",
        "\u{a0}=",
        "\u{2003}+",
        "\0=",
    ];
    // Prefix validation is shared by every cell; cover prefixes and fields separately.
    let cases = prefixes
        .into_iter()
        .map(|prefix| ("password", format!("{prefix}1+1")))
        .chain(
            ["name", "username", "url", "notes"]
                .into_iter()
                .map(|field| (field, "=1+1".to_string())),
        );
    for (field, value) in cases {
        let mut vault = memory();
        let entry = &mut vault.item_mut(1).unwrap().entry;
        match field {
            "name" => entry.name = value.clone(),
            "username" => entry.username = Some(value.clone()),
            "password" => entry.password = value.clone().into(),
            "url" => entry.url = Some(value.clone()),
            _ => entry.notes = Some(value.clone().into()),
        }
        fs::write(&csv, b"existing export").unwrap();
        let error = vault.export(csv.display().to_string(), true).unwrap_err();
        assert!(error.to_string().contains(".json"));
        assert_eq!(fs::read(&csv).unwrap(), b"existing export");
        fs::remove_file(&csv).unwrap();
        assert!(vault.export(csv.display().to_string(), false).is_err());
        assert!(!csv.exists());
        vault.export(json.display().to_string(), true).unwrap();
        let restored = import_json(&fs::read_to_string(&json).unwrap(), "export.json").unwrap();
        assert_eq!(
            serde_json::to_value(&restored[0].entry).unwrap()[field],
            value
        );
    }
}

#[test]
fn cloud_updates_authenticate_identity_before_replacing_disk_or_memory() {
    let (dir, mut vault, mut credentials) = persisted();
    let before = fs::read(dir.path().join("test.enc")).unwrap();
    let original = vault.clone();
    let mut remote = vault.clone();
    remote.data.vault_id = [8; 16];
    let plaintext = persistence::encode_document(&remote.data, None).unwrap();
    let encrypted = try_encrypt_file_in_place(&mut key(42), plaintext.to_vec()).unwrap();
    assert!(vault.apply_cloud(&mut credentials, &encrypted).is_err());
    assert_eq!(fs::read(dir.path().join("test.enc")).unwrap(), before);
    assert_eq!(vault, original);
    let mut corrupt = before.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(vault.apply_cloud(&mut credentials, &corrupt).is_err());
    assert_eq!(vault, original);
    assert_eq!(fs::read(dir.path().join("test.enc")).unwrap(), before);

    remote.data.vault_id = vault.vault_id();
    remote.data.revision += 1;
    remote
        .data
        .items
        .get_mut(&ItemId::try_from(1).unwrap())
        .unwrap()
        .entry
        .name = "Remote edit".into();
    let plaintext = persistence::encode_document(&remote.data, None).unwrap();
    let encrypted = try_encrypt_file_in_place(&mut key(42), plaintext.to_vec()).unwrap();
    vault.apply_cloud(&mut credentials, &encrypted).unwrap();
    assert_eq!(vault.data, remote.data);
    assert_eq!(reopen(&vault).data, remote.data);
}

#[test]
fn search_indexes_follow_metadata_changes_without_retaining_secret_fields_or_notes() {
    let mut vault = memory();
    let item = vault.item_mut(1).unwrap();
    item.entry.name = "ÉCOLE".into();
    item.entry.notes = Some("private-note-token".into());
    item.metadata.custom_fields = vec![
        CustomField {
            name: "Public".into(),
            value: "INDEX-ME".into(),
            secret: false,
        },
        CustomField {
            name: "Hidden".into(),
            value: "DO-NOT-INDEX".into(),
            secret: true,
        },
    ];
    let before = persistence::encode_document(&vault.data, None).unwrap();
    let find = |vault: &Vault, query: &str| {
        vault
            .management_list(SearchFilter {
                query: Some(query.into()),
                ..Default::default()
            })
            .unwrap()
            .items
            .iter()
            .any(|item| item.id == 1)
    };
    assert!(find(&vault, "école"));
    assert!(find(&vault, "index-me"));
    assert!(find(&vault, "private-note-token"));
    assert!(!find(&vault, "do-not-index"));
    assert_eq!(
        *before,
        *persistence::encode_document(&vault.data, None).unwrap()
    );
    // A failed transaction leaves the old index and metadata intact.
    let fail: Result<(), VaultError> = vault.transaction(
        TransactionScope::Entry(1),
        &mut VaultCredentials::default(),
        |staged| {
            staged.item_mut(1).unwrap().entry.name = "Uncommitted".into();
            Err(VaultError::Validation("synthetic failure".into()))
        },
    );
    assert!(fail.is_err());
    assert!(find(&vault, "école"));
    assert!(!find(&vault, "uncommitted"));
    vault
        .transaction(
            TransactionScope::Entry(1),
            &mut VaultCredentials::default(),
            |staged| {
                let item = staged.item_mut(1).unwrap();
                item.entry.name = "Committed".into();
                item.entry.notes = Some("changed-notes".into());
                item.metadata.custom_fields[0].secret = true;
                Ok((true, ()))
            },
        )
        .unwrap();
    assert!(find(&vault, "committed"));
    assert!(!find(&vault, "école"));
    assert!(!find(&vault, "index-me"));
    assert!(!find(&vault, "private-note-token"));
    assert!(find(&vault, "changed-notes"));
}

#[test]
fn portable_import_fast_path_preserves_strict_fields_escaped_tags_and_external_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("portable.json");
    memory().export(path.display().to_string(), false).unwrap();
    let source = fs::read_to_string(path).unwrap();
    assert!(import_json(&source, "portable.json").is_ok());
    let duplicated = source.replacen("\"version\": 1", "\"version\": 1, \"version\": 1", 1);
    assert_ne!(duplicated, source);
    assert!(import_json(&duplicated, "portable.json").is_err());
    let duplicated = source.replacen("\"name\":", "\"name\": \"duplicate\", \"name\":", 1);
    assert!(import_json(&duplicated, "portable.json").is_err());
    let escaped = source.replace(PORTABLE_FORMAT, r"password-manager-portabl\u0065");
    assert!(import_json(&escaped, "portable.json").is_ok());
    let external =
        r#"[{"name":"External","password":"exact password","notes":"password-manager-portable"}]"#;
    let items = import_json(external, "external.json").unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].entry.password.expose(), "exact password");
}

#[test]
fn optimization_caches_preserve_unchanged_fields_and_refresh_sites() {
    let mut vault = memory();
    let mut key = VaultCredentials::Locked;
    let score = vault.item(1).unwrap().password_score();
    let strength = vault.item(1).unwrap().strength.0.clone();
    let mut change = update(1, "pw");
    change.entry.password = None;
    change.entry.update.name = Some("Renamed".into());
    vault
        .update_typed_entry_with_limit(change, &mut key, 10)
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &strength,
        &vault.item(1).unwrap().strength.0
    ));
    assert_eq!(vault.item(1).unwrap().password_score(), score);
    let mut change = update(1, "pw");
    change.entry.password = None;
    change.entry.update.url = Some("https://one.example.invalid".into());
    vault
        .update_typed_entry_with_limit(change, &mut key, 10)
        .unwrap();
    assert_eq!(vault.browser_logins("https://one.example.invalid").len(), 1);
    let mut change = update(1, "pw");
    change.entry.password = None;
    change.entry.update.url = Some("https://two.example.invalid".into());
    vault
        .update_typed_entry_with_limit(change, &mut key, 10)
        .unwrap();
    assert!(
        vault
            .browser_logins("https://one.example.invalid")
            .is_empty()
    );
    assert_eq!(vault.browser_logins("https://two.example.invalid").len(), 1);
}

#[test]
fn batched_edits_commit_once_and_roll_back_together() {
    let (_dir, mut vault, mut key) = persisted();
    let before = vault.vault_revision();
    let revision = vault.revision(1).unwrap();
    let rename = || {
        let mut change = update(1, "unused");
        change.entry.password = None;
        change.entry.update.name = Some("Batch name".into());
        change
    };
    persistence::with_write_fault(1, || {
        assert!(
            vault
                .update_many(
                    vec![rename(), update(1, "new-batch-password")],
                    &mut key,
                    10
                )
                .is_err()
        );
    });
    assert_eq!(vault.vault_revision(), before);
    assert_ne!(vault.item(1).unwrap().entry.name, "Batch name");
    assert!(
        vault
            .update_many(
                vec![rename(), update(1, "new-batch-password")],
                &mut key,
                10
            )
            .unwrap()
    );
    assert_eq!(vault.vault_revision(), before + 1);
    assert_eq!(vault.revision(1), Some(revision + 1));
    let reopened = reopen(&vault);
    assert_eq!(reopened.item(1).unwrap().entry.name, "Batch name");
    assert_eq!(
        reopened.item(1).unwrap().entry.password.expose(),
        "new-batch-password"
    );
}

#[test]
fn cancelled_cold_audits_do_not_evaluate_passwords() {
    let vault = memory();
    let prepared = vault.prepare_audit(&AuditOptions::default());
    assert!(prepared.finish(|| true).is_err());
    assert!(vault.item(1).unwrap().strength.0.get().is_none());
    let _ = vault
        .prepare_audit(&AuditOptions::default())
        .finish(|| false)
        .unwrap();
    assert!(vault.item(1).unwrap().strength.0.get().is_some());
}

#[test]
fn batch_edits_resolve_initial_names_and_use_one_revision_increment() {
    let mut vault = memory();
    let mut key = VaultCredentials::Locked;
    vault.data.revision = MAX_ITEM_ID - 1;
    vault.item_mut(1).unwrap().revision = MAX_ITEM_ID - 1;
    let mut rename = update(1, "unused");
    rename.entry.password = None;
    rename.entry.target = Target::Name("first".into());
    rename.entry.update.name = Some("Renamed".into());
    let mut password = update(1, "batch password");
    password.entry.target = Target::Name("first".into());
    assert!(
        vault
            .update_many(vec![rename, password], &mut key, 10)
            .unwrap()
    );
    assert_eq!(vault.vault_revision(), MAX_ITEM_ID);
    assert_eq!(vault.revision(1), Some(MAX_ITEM_ID));
    assert_eq!(vault.item(1).unwrap().entry.name, "Renamed");
    assert_eq!(
        vault.item(1).unwrap().entry.password.expose(),
        "batch password"
    );
    assert_eq!(vault.item(1).unwrap().history.len(), 1);
}

#[test]
fn mutation_delta_budget_includes_url_encoding_overhead() {
    let mut vault = memory();
    let mut key = VaultCredentials::Locked;
    vault.item_mut(1).unwrap().metadata.additional_urls = vec!["x".into(); 40_000];
    assert!(
        rmp_serde::to_vec_named(&vault.management_list(SearchFilter::default()).unwrap())
            .unwrap()
            .len()
            > 64 * 1024
    );
    let mut rename = update(1, "unused");
    rename.entry.password = None;
    rename.entry.update.name = Some("Changed".into());
    vault
        .update_typed_entry_with_limit(rename, &mut key, 10)
        .unwrap();
    assert!(
        vault.mutation_changes().is_none(),
        "large metadata must fall back to a full refresh"
    );
}
#[test]
fn wiping_items_clears_entry_and_metadata_text() {
    let mut vault = Vault::from_entries(
        vec![VaultEntry {
            id: 1,
            name: "Account".into(),
            username: Some("user".into()),
            url: Some("https://example.test".into()),
            ..Default::default()
        }],
        None,
    );
    vault.set_test_metadata(
        1,
        ItemKind::Login,
        vec!["https://other.test".into()],
        vec![CustomField {
            name: "Recovery label".into(),
            value: "1234".into(),
            secret: true,
        }],
    );
    let item = vault.data.items.values_mut().next().unwrap();
    item.wipe();
    assert!(item.entry.name.is_empty());
    assert_eq!((&item.entry.username, &item.entry.url), (&None, &None));
    assert!(item.metadata.additional_urls.is_empty());
    assert!(item.metadata.custom_fields.is_empty());
    vault.zeroize();
    assert!(vault.data.items.is_empty());
}
#[test]
fn schema_two_documents_remain_readable_and_save_as_schema_three() {
    let vault = memory();
    let bytes = persistence::encode_document(&vault.data, None).unwrap();
    let mut document: serde_json::Value = rmp_serde::from_slice(&bytes).unwrap();
    document["schema_version"] = 2.into();
    for item in document["items"].as_array_mut().unwrap() {
        item.as_object_mut().unwrap().remove("attachments");
        let metadata = item["metadata"].as_object_mut().unwrap();
        metadata.remove("tags");
        metadata.remove("favorite");
    }
    let bytes = rmp_serde::to_vec_named(&document).unwrap();
    let data = persistence::decode_document(&bytes).unwrap();
    assert_eq!(data, vault.data);

    // Existing encrypted backups embed the same schema 2 document.
    let directory = tempfile::tempdir().unwrap();
    let mut backup = BACKUP_MAGIC.to_vec();
    backup.push(2);
    backup.extend(try_encrypt_file_in_place(&mut credentials(), bytes).unwrap());
    let mut restored_key = credentials();
    let filename = backup::decode_backup(&backup, &mut restored_key, directory.path()).unwrap();
    let restored =
        persistence::lookup_vault_in(directory.path(), &mut restored_key, Some(&filename))
            .unwrap()
            .unwrap()
            .1;
    assert_eq!(restored.data.items, data.items);
    assert_ne!(restored.data.vault_id, data.vault_id);

    let saved = persistence::encode_document(&data, None).unwrap();
    let saved: serde_json::Value = rmp_serde::from_slice(&saved).unwrap();
    assert_eq!(saved["schema_version"], 3);
    assert_eq!(saved["items"][0]["metadata"]["tags"], serde_json::json!([]));
    assert_eq!(saved["items"][0]["metadata"]["favorite"], false);
    assert_eq!(saved["items"][0]["attachments"], serde_json::json!([]));
}

#[test]
fn notes_search_matches_previous_unicode_semantics_and_repeated_prefixes() {
    let late = format!("{}aTaRgEt", "a".repeat(4096));
    for notes in [
        None,
        Some(""),
        Some("MiXeD Private NOTE"),
        Some("ÖFFENTLICH K İ ΟΣ"),
        Some(late.as_str()),
    ] {
        let mut record = entry(1, "Public account", "synthetic-password");
        record.notes = notes.map(Into::into);
        let vault = Vault::from_entries(vec![record], None);
        for needle in [
            "",
            "private note",
            "NOTE",
            "öffentlich",
            "k",
            "i\u{307}",
            "ος",
            "aTARGET",
            "aaaaab",
            "\0",
            "public",
        ] {
            for filter in [
                SearchFilter {
                    query: Some(needle.into()),
                    ..Default::default()
                },
                SearchFilter {
                    notes: Some(needle.into()),
                    ..Default::default()
                },
                SearchFilter {
                    query: Some("public".into()),
                    notes: Some(needle.into()),
                    ..Default::default()
                },
                SearchFilter {
                    query: Some(needle.into()),
                    name: Some("missing".into()),
                    ..Default::default()
                },
            ] {
                assert_eq!(
                    serde_json::to_value(vault.management_list(filter.clone()).unwrap()).unwrap(),
                    serde_json::to_value(vault.management_list_finder_reference(filter).unwrap())
                        .unwrap(),
                    "notes {notes:?}, needle {needle:?}",
                );
            }
        }
    }
}

proptest! {
    #[test]
    fn notes_search_preserves_reference_results(
        text in proptest::option::of(proptest::prop_oneof!["[A-Za-z0-9 \\t\\n]{0,512}", ".{0,256}"]),
        needle in proptest::prop_oneof!["[A-Za-z0-9 ]{0,32}", ".{0,32}"],
    ) {
        let mut record = entry(1, "Public account", "synthetic-password");
        record.notes = text.map(Into::into);
        let vault = Vault::from_entries(vec![record], None);
        for filter in [
            SearchFilter { query: Some(needle.clone()), ..Default::default() },
            SearchFilter { notes: Some(needle.clone().into()), ..Default::default() },
            SearchFilter { query: Some(needle.clone()), notes: Some("note".into()), ..Default::default() },
        ] {
            prop_assert_eq!(
                serde_json::to_value(vault.management_list(filter.clone()).unwrap()).unwrap(),
                serde_json::to_value(vault.management_list_finder_reference(filter).unwrap()).unwrap(),
            );
        }
    }
}

#[test]
fn paged_lists_preserve_totals_order_and_invalidate_cached_names() {
    let mut vault = Vault::from_entries(
        (1..=300)
            .map(|id| entry(id, &format!("Group {}", id % 7), "synthetic"))
            .collect(),
        None,
    );
    for (id, item) in &mut vault.data.items {
        item.metadata.favorite = id.0 % 5 != 0;
        item.metadata.tags = vec![if id.0 % 2 == 0 { "Work" } else { "Home" }.into()];
    }
    for descending in [false, true] {
        for favorite in [None, Some(true), Some(false)] {
            let filter = SearchFilter {
                list: ListOptions {
                    sort: SortField::Name,
                    descending,
                    favorite,
                    ..Default::default()
                },
                ..Default::default()
            };
            let reference = vault
                .management_list_list_reference(filter.clone())
                .unwrap();
            let mut ids = Vec::new();
            for offset in (0..reference.total).step_by(37) {
                let mut page_filter = filter.clone();
                page_filter.list.offset = offset;
                page_filter.list.limit = Some(37);
                let page = vault.management_list(page_filter).unwrap();
                assert_eq!(page.total, reference.total);
                assert_eq!(page.revision, vault.data.revision);
                assert!(page.items.len() <= 37);
                ids.extend(page.items.iter().map(|item| item.id));
            }
            assert_eq!(
                ids,
                reference
                    .items
                    .iter()
                    .map(|item| item.id)
                    .collect::<Vec<_>>()
            );
        }
    }
    assert!(vault.has_ordered_ids(SortField::Name));
    let mut key = VaultCredentials::default();
    let mut change = update(1, "changed-synthetic");
    change.entry.update.name = Some("AAA first".into());
    vault
        .update_typed_entry_with_limit(change, &mut key, 10)
        .unwrap();
    // Committed edits update the cached order in place.
    assert!(vault.has_ordered_ids(SortField::Name));
    let page = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                limit: Some(1),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.items[0].id, 1);
    for limit in [0, 1001] {
        assert!(
            vault
                .management_list(SearchFilter {
                    list: ListOptions {
                        limit: Some(limit),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .is_err()
        );
    }
    let page = vault
        .management_list(SearchFilter {
            list: ListOptions {
                offset: usize::MAX,
                limit: Some(50),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 300);
    assert!(page.items.is_empty());
    vault.zeroize();
    assert!(vault.data.search_columns.0.get().is_none());
}

#[test]
fn early_metadata_filters_match_prior_search_and_skip_unneeded_indexes() {
    let mut vault = memory();
    vault.item_mut(1).unwrap().metadata.favorite = true;
    for query in [None, Some("private note"), Some("secret"), Some("")] {
        for favorite in [None, Some(true), Some(false)] {
            for kind in [None, Some(ItemKind::Login), Some(ItemKind::SecureNote)] {
                let filter = SearchFilter {
                    query: query.map(Into::into),
                    list: ListOptions {
                        favorite,
                        kind,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                assert_eq!(
                    serde_json::to_value(vault.management_list(filter.clone()).unwrap()).unwrap(),
                    serde_json::to_value(vault.management_list_list_reference(filter).unwrap())
                        .unwrap()
                );
            }
        }
    }
    let fresh = memory();
    assert!(fresh.item(1).unwrap().search.0.get().is_none());
    let page = fresh
        .management_list(SearchFilter {
            query: Some("private note".into()),
            list: ListOptions {
                kind: Some(ItemKind::SecureNote),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 0);
    assert!(fresh.item(1).unwrap().search.0.get().is_none());
}

#[test]
fn page_facets_include_global_navigation_without_leaking_private_fields() {
    let mut vault = memory();
    vault.item_mut(1).unwrap().metadata.tags = vec!["Work".into()];
    vault.item_mut(2).unwrap().metadata.tags = vec!["Elsewhere".into()];
    let page = vault
        .management_list(SearchFilter {
            query: Some("no matches here".into()),
            list: ListOptions {
                limit: Some(1),
                include_facets: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 0);
    assert!(page.items.is_empty());
    let facets = page.facets.unwrap();
    assert_eq!(facets.total, 2);
    assert_eq!(facets.tags, ["Elsewhere", "Work"]);
    let serialized = serde_json::to_string(&facets).unwrap();
    assert!(!serialized.contains("secret"));
    assert!(
        vault
            .management_list(SearchFilter::default())
            .unwrap()
            .facets
            .is_none()
    );
}

#[test]
fn selective_name_search_does_not_build_a_whole_vault_order() {
    let vault = Vault::from_entries(
        (1..=1000)
            .map(|id| {
                entry(
                    id,
                    if id <= 200 { "Selected" } else { "Other" },
                    "synthetic",
                )
            })
            .collect(),
        None,
    );
    let filter = SearchFilter {
        name: Some("selected".into()),
        list: ListOptions {
            sort: SortField::Name,
            ..Default::default()
        },
        ..Default::default()
    };
    let page = vault.management_list(filter.clone()).unwrap();
    assert_eq!(page.total, 200);
    assert!(!vault.has_ordered_ids(SortField::Name));
    let all = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total, 1000);
    assert!(vault.has_ordered_ids(SortField::Name));
    assert_eq!(
        serde_json::to_value(page).unwrap(),
        serde_json::to_value(vault.management_list(filter).unwrap()).unwrap()
    );
}

#[test]
fn result_cursors_page_without_repeating_queries_and_never_cross_vaults() {
    let mut vault = Vault::from_entries(
        (1..=120)
            .map(|id| entry(id, &format!("Account {id:03}"), "synthetic"))
            .collect(),
        None,
    );
    let first = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                limit: Some(50),
                cache_results: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let token = first.cursor.unwrap();
    let continuation = |token: &str, offset| SearchFilter {
        list: ListOptions {
            cursor: Some(token.into()),
            limit: Some(50),
            offset,
            ..Default::default()
        },
        ..Default::default()
    };
    let next = vault.management_list(continuation(&token, 50)).unwrap();
    assert_eq!(next.items[0].id, 51);
    assert_eq!(next.total, 120);
    let other = memory();
    assert!(other.management_list(continuation(&token, 0)).is_err());
    let mut wrong = continuation(&token, 0);
    wrong.query = Some("different".into());
    assert!(vault.management_list(wrong).is_err());
    vault
        .bulk_edit(
            vec![1],
            first.revision,
            crate::types::BulkAction::Trash,
            &mut key(42),
        )
        .unwrap();
    assert!(vault.management_list(continuation(&token, 50)).is_err());
    let refreshed = vault.refresh_list(&token, 50).unwrap().unwrap();
    assert_eq!(refreshed.order, (2..=51).collect::<Vec<_>>());
    assert_eq!(
        refreshed.items.iter().map(|i| i.id).collect::<Vec<_>>(),
        [51]
    );
    assert_eq!(refreshed.total, 119);
    assert_eq!(
        vault
            .management_list(continuation(&refreshed.cursor, 50))
            .unwrap()
            .items[0]
            .id,
        52
    );
    vault.zeroize();
    assert!(vault.refresh_list(&refreshed.cursor, 50).unwrap().is_none());
}

#[test]
fn incremental_list_refresh_matches_full_sort_after_name_edits() {
    for descending in [false, true] {
        let mut vault = Vault::from_entries(
            (1..=200)
                .map(|id| entry(id, &format!("Group {}", id % 7), "synthetic"))
                .collect(),
            None,
        );
        let filter = SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                descending,
                limit: Some(50),
                cache_results: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let page = vault.management_list(filter.clone()).unwrap();
        let token = page.cursor.unwrap();
        let empty = vault.refresh_list(&token, 50).unwrap().unwrap();
        assert!(empty.items.is_empty());
        let mut change = update(100, "synthetic");
        change.entry.update.name = Some("AAA new title".into());
        vault
            .update_typed_entry_with_limit(change, &mut key(42), 10)
            .unwrap();
        let delta = vault.refresh_list(&token, 50).unwrap().unwrap();
        let full = vault.management_list(filter).unwrap();
        let mut known: HashMap<_, _> = page.items.into_iter().map(|item| (item.id, item)).collect();
        for item in delta.items {
            known.insert(item.id, item);
        }
        let patched: Vec<_> = delta
            .order
            .into_iter()
            .map(|id| known.remove(&id).unwrap())
            .collect();
        assert_eq!(
            serde_json::to_value(patched).unwrap(),
            serde_json::to_value(full.items).unwrap()
        );
        // More than one intervening write must conservatively fall back.
        vault
            .bulk_edit(
                vec![2],
                vault.data.revision,
                crate::types::BulkAction::Trash,
                &mut key(42),
            )
            .unwrap();
        assert!(vault.refresh_list(&token, 50).unwrap().is_none());
    }
}

#[test]
fn result_cache_eviction_and_filtered_refresh_are_conservative() {
    let vault = memory();
    let filter = || SearchFilter {
        list: ListOptions {
            limit: Some(1),
            cache_results: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let token = vault.management_list(filter()).unwrap().cursor.unwrap();
    for _ in 0..4 {
        vault.management_list(filter()).unwrap();
    }
    assert!(vault.refresh_list(&token, 1).unwrap().is_none());
    let filtered = vault
        .management_list(SearchFilter {
            query: Some("first".into()),
            ..filter()
        })
        .unwrap();
    assert!(
        vault
            .refresh_list(filtered.cursor.as_ref().unwrap(), 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn bulk_edits_are_atomic_and_reject_stale_or_invalid_selections() {
    use crate::types::BulkAction;
    let mut vault = memory();
    let before = vault.clone();
    assert!(
        vault
            .bulk_edit(vec![1, 99], 0, BulkAction::Trash, &mut key(42))
            .is_err()
    );
    assert!(
        vault
            .bulk_edit(vec![1, 1], 0, BulkAction::Trash, &mut key(42))
            .is_err()
    );
    assert_eq!(vault, before);
    vault
        .bulk_edit(
            vec![1, 2],
            0,
            BulkAction::AddTags {
                tags: vec![" Work ".into()],
            },
            &mut key(42),
        )
        .unwrap();
    assert_eq!(vault.data.revision, 1);
    assert_eq!(vault.item(1).unwrap().metadata.tags, ["Work"]);
    assert_eq!(vault.item(2).unwrap().metadata.tags, ["Work"]);
    let starred = |vault: &Vault| [1, 2].map(|id| vault.item(id).unwrap().metadata.favorite);
    let favorite = |favorite| BulkAction::Favorite { favorite };
    assert!(
        vault
            .bulk_edit(vec![1, 2], 1, favorite(true), &mut key(42))
            .unwrap()
    );
    assert_eq!((vault.data.revision, starred(&vault)), (2, [true, true]));
    // Starring what is already starred changes nothing and says so.
    assert!(
        !vault
            .bulk_edit(vec![1, 2], 2, favorite(true), &mut key(42))
            .unwrap()
    );
    assert_eq!(vault.data.revision, 2);
    assert!(
        vault
            .bulk_edit(vec![2], 2, favorite(false), &mut key(42))
            .unwrap()
    );
    assert_eq!((vault.data.revision, starred(&vault)), (3, [true, false]));
    assert!(
        vault
            .bulk_edit(vec![1, 2], 0, BulkAction::Trash, &mut key(42))
            .is_err()
    );
    vault
        .bulk_edit(vec![1, 2], 3, BulkAction::Trash, &mut key(42))
        .unwrap();
    assert_eq!(vault.data.revision, 4);
    assert_eq!(vault.active_items().count(), 0);

    let mut vault = memory();
    vault.item_mut(2).unwrap().metadata.tags = (0..item_rules::MAX_TAGS)
        .map(|i| format!("tag-{i}"))
        .collect();
    let before = vault.clone();
    assert!(
        vault
            .bulk_edit(
                vec![1, 2],
                0,
                BulkAction::AddTags {
                    tags: vec!["new".into()]
                },
                &mut key(42)
            )
            .is_err()
    );
    assert_eq!(vault, before);
}

#[test]
fn bulk_commit_failures_preserve_all_or_commit_all_and_invalidate_cursors() {
    use crate::types::BulkAction;
    for fault in [1, 2] {
        let (_dir, mut vault, mut key) = persisted();
        let ids: Vec<_> = vault
            .data
            .items
            .keys()
            .map(|id| id.public().unwrap())
            .collect();
        let before = vault.data.clone();
        let page = vault
            .management_list(SearchFilter {
                list: ListOptions {
                    limit: Some(50),
                    cache_results: true,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let error = persistence::with_write_fault(fault, || {
            vault.bulk_edit(
                ids.clone(),
                vault.vault_revision(),
                BulkAction::Trash,
                &mut key,
            )
        })
        .unwrap_err();
        assert_eq!(error.committed(), fault == 2);
        if fault == 1 {
            assert_eq!(vault.data, before);
        } else {
            assert_eq!(vault.vault_revision(), before.revision + 1);
            assert!(ids.iter().all(|id| !vault.item(*id).unwrap().active()));
            assert_eq!(reopen(&vault).data, vault.data);
            assert!(
                vault
                    .management_list(SearchFilter {
                        list: ListOptions {
                            cursor: page.cursor,
                            limit: Some(50),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .is_err()
            );
        }
    }
}

#[test]
fn simple_search_dispatch_preserves_unicode_filters_and_trash_boundaries() {
    let mut vault = Vault::from_entries(
        vec![
            entry(1, "ÉCOLE", "private-password"),
            entry(2, "ΟΣ", "synthetic"),
            entry(3, "İSTANBUL", "synthetic"),
        ],
        None,
    );
    vault.item_mut(1).unwrap().metadata.favorite = true;
    for trashed in [false, true] {
        if trashed {
            vault
                .delete_entry(Target::Id(2), &mut VaultCredentials::default())
                .unwrap();
        }
        for name in [
            None,
            Some(""),
            Some("école"),
            Some("ΟΣ"),
            Some("ος"),
            Some("οσ"),
            Some("İSTANBUL"),
            Some("private-password"),
            Some("a longer missing account name"),
        ] {
            for kind in [None, Some(ItemKind::Login), Some(ItemKind::SecureNote)] {
                for favorite in [None, Some(false), Some(true)] {
                    for has_totp in [None, Some(false), Some(true)] {
                        let filter = SearchFilter {
                            name: name.map(Into::into),
                            list: ListOptions {
                                kind,
                                favorite,
                                has_totp,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        assert_eq!(
                            serde_json::to_value(vault.management_list(filter.clone()).unwrap())
                                .unwrap(),
                            serde_json::to_value(
                                vault.management_list_before_dispatch(filter).unwrap()
                            )
                            .unwrap(),
                            "name={name:?}, kind={kind:?}, favorite={favorite:?}, totp={has_totp:?}, trashed={trashed}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn incremental_refresh_handles_add_restore_purge_and_id_order() {
    for sort in [SortField::Id, SortField::Name] {
        for descending in [false, true] {
            for action in ["add", "restore", "purge"] {
                let mut vault = Vault::from_entries(
                    (1..=30)
                        .map(|id| entry(id, &format!("Name {:03}", id * 7 % 31), "synthetic"))
                        .collect(),
                    None,
                );
                if action != "add" {
                    vault.delete_entry(Target::Id(5), &mut key(42)).unwrap();
                }
                let filter = SearchFilter {
                    list: ListOptions {
                        sort,
                        descending,
                        limit: Some(12),
                        cache_results: true,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let page = vault.management_list(filter.clone()).unwrap();
                match action {
                    "add" => {
                        vault
                            .add_entry(
                                crate::types::PasswordEntry {
                                    name: "AAA new item".into(),
                                    username: None,
                                    password: "synthetic".into(),
                                    url: None,
                                    notes: None,
                                    copy: false,
                                },
                                &mut key(42),
                            )
                            .unwrap();
                    }
                    "restore" => {
                        vault.restore_trashed(5, &mut key(42)).unwrap();
                    }
                    _ => {
                        vault.purge_trash(Some(5), &mut key(42)).unwrap();
                    }
                }
                let delta = vault
                    .refresh_list(page.cursor.as_ref().unwrap(), 12)
                    .unwrap()
                    .unwrap();
                let full = vault
                    .management_list(SearchFilter {
                        list: ListOptions {
                            sort,
                            descending,
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .unwrap();
                let mut known: HashMap<_, _> = page.items.into_iter().map(|i| (i.id, i)).collect();
                for item in delta.items {
                    known.insert(item.id, item);
                }
                let patched: Vec<_> = delta
                    .order
                    .iter()
                    .map(|id| known.get(id).unwrap())
                    .collect();
                assert_eq!(
                    serde_json::to_value(patched).unwrap(),
                    serde_json::to_value(&full.items[..12]).unwrap(),
                    "{action}, {sort:?}, descending={descending}"
                );
                assert_eq!(delta.total, full.total);
                let next = vault
                    .management_list(SearchFilter {
                        list: ListOptions {
                            cursor: Some(delta.cursor),
                            offset: 12,
                            limit: Some(12),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(
                    serde_json::to_value(next.items).unwrap(),
                    serde_json::to_value(&full.items[12..24]).unwrap()
                );
            }
        }
    }
}

#[test]
fn selection_reconciliation_preserves_active_ids_without_item_contents() {
    let mut vault = memory();
    let before = vault.vault_revision();
    let selection = vault.selection(&[2, 1, 999]).unwrap();
    assert_eq!(selection.ids, [2, 1]);
    assert_eq!(selection.revision, before);
    assert!(vault.selection(&[1, 1]).is_err());
    assert!(vault.selection(&(1..=1001).collect::<Vec<_>>()).is_err());
    vault.delete_entry(Target::Id(2), &mut key(42)).unwrap();
    let selection = vault.selection(&[2, 1]).unwrap();
    assert_eq!(selection.ids, [1]);
    assert_eq!(selection.revision, before + 1);
    let wire = serde_json::to_value(selection).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 2);
    assert!(vault.selection(&[]).unwrap().ids.is_empty());
}

#[test]
fn invalid_derived_caches_fall_back_without_panicking() {
    let mut vault = Vault::from_entries(
        (2..=201).map(|id| entry(id, "Same", "synthetic")).collect(),
        None,
    );
    let page = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                limit: Some(200),
                cache_results: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    // Simulate a future mutation accidentally bypassing the invalidation hooks.
    let mut extra = Vault::from_entries(vec![entry(1, "Same", "synthetic")], None);
    vault.data.items.append(&mut extra.data.items);
    let sorted = vault
        .management_list(SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sorted.items[0].id, 1);
    vault.data.items.retain(|id, _| id.public().unwrap() == 1);
    assert!(
        vault
            .management_list(SearchFilter {
                list: ListOptions {
                    cursor: page.cursor.clone(),
                    limit: Some(200),
                    ..Default::default()
                },
                ..Default::default()
            })
            .is_err()
    );
    let mut edit = update(1, "synthetic");
    edit.entry.update.name = Some("ZZZ changed".into());
    vault
        .update_typed_entry_with_limit(edit, &mut key(42), 0)
        .unwrap();
    assert!(
        vault
            .refresh_list(page.cursor.as_ref().unwrap(), 200)
            .unwrap()
            .is_none()
    );
}

#[test]
fn search_columns_match_per_item_search_follow_edits_and_survive_stale_layouts() {
    let mut vault = Vault::from_entries(
        (1..=300)
            .map(|id| {
                let mut entry = entry(id, &format!("École account {id:03}"), "synthetic");
                entry.username = (id % 3 != 0).then(|| format!("person-{id}@example.invalid"));
                entry.notes = (id % 5 == 0).then(|| format!("private note {id}").into());
                entry
            })
            .collect(),
        None,
    );
    for id in (1..=300).step_by(7) {
        let item = vault.item_mut(id).unwrap();
        item.metadata.tags = vec!["Work".into()];
        item.metadata.custom_fields = vec![
            CustomField {
                name: "Environment".into(),
                value: format!("production {id}").into(),
                secret: false,
            },
            CustomField {
                name: "Token".into(),
                value: "hidden-value".into(),
                secret: true,
            },
        ];
    }
    let ids = |items: Vec<&Item>| items.iter().map(|item| item.entry.id).collect::<Vec<_>>();
    let filters = |needle: &str| {
        [
            SearchFilter {
                name: Some(needle.into()),
                ..Default::default()
            },
            SearchFilter {
                query: Some(needle.into()),
                ..Default::default()
            },
            SearchFilter {
                name: Some("account".into()),
                query: Some(needle.into()),
                ..Default::default()
            },
        ]
    };
    let compare = |vault: &Vault| {
        for needle in [
            "account 007",
            "account",
            "École",
            "e",
            "missing",
            "person-1",
            "production 14",
            "work",
            "private note 1",
            "hidden-value",
            "\u{ff}",
            "",
        ] {
            for filter in filters(needle) {
                assert_eq!(
                    ids(vault.search_items(&filter)),
                    ids(vault.search_items_finder_reference(&filter)),
                    "{filter:?}"
                );
            }
        }
    };
    compare(&vault);
    assert!(vault.data.search_columns.0.get().is_some());
    let name = |vault: &Vault, needle: &str| {
        ids(vault.search_items(&SearchFilter {
            name: Some(needle.into()),
            ..Default::default()
        }))
    };
    // Edits clear the columns; the next search rebuilds them.
    vault.item_mut(5).unwrap().entry.name = "Renamed".into();
    assert!(vault.data.search_columns.0.get().is_none());
    assert_eq!(name(&vault, "renamed"), [5]);
    // Columns that no longer describe the item list fall back to direct checks.
    vault.data.items.remove(&ItemId::from_public(2).unwrap());
    vault.data.items.insert(
        ItemId::from_public(301).unwrap(),
        Item::new(
            entry(301, "Inserted", "synthetic"),
            EntryMetadata::default(),
        ),
    );
    assert!(vault.data.search_columns.0.get().is_some());
    assert_eq!(name(&vault, "inserted"), [301]);
    compare(&vault);
    // Locking wipes the columns with the rest of the vault data.
    vault.data.wipe_items();
    assert!(vault.data.search_columns.0.get().is_none());
}
