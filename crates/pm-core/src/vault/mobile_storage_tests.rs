//! Transaction storage (docs/storage-log.md) through the Android host: open,
//! save and every unlock route on app-private vaults, tampering,
//! truncation, stale writers and injected storage faults, plus opt-in
//! benchmarks (`mobile_storage_benchmarks`). Synthetic data only.
use super::test_support::*;
use super::*;
use crate::benchmarks::Config;

const PASSWORD: &str = "Cedar-Lantern-Quartz-9274!";
/// The log's default frame-tail budget (`spill_frames` restores it).
const TAIL_BYTES: usize = 16 * 1024;

fn request(api: &MobileVault, value: Value) -> Result<Value, String> {
    keyed(api, value)
}

fn unlock(api: &MobileVault, name: &str) -> Result<Value, String> {
    request(
        api,
        json!({"op": "unlock", "vault": name, "password": PASSWORD}),
    )
}

fn uses_log(api: &MobileVault) -> bool {
    api.state()
        .session
        .vault()
        .is_some_and(Vault::uses_transaction_storage)
}

/// The open session's state, for comparing with what the disk opens as.
fn data(api: &MobileVault) -> Option<VaultData> {
    api.state().session.vault().map(|vault| vault.data.clone())
}

/// A created vault with `count` logins in app-private storage.
fn app(count: usize) -> (tempfile::TempDir, MobileVault, String) {
    let temp = tempfile::tempdir().unwrap();
    let mut api = MobileVault::new(temp.path().into()).unwrap();
    let name = request(&api, json!({"op": "create", "password": PASSWORD})).unwrap()["vault"]
        .as_str()
        .unwrap()
        .to_owned();
    for i in 1..=count {
        save(
            &mut api,
            &format!("Synthetic {i}"),
            &format!("person-{i}"),
            "synthetic-secret",
            "https://example.invalid",
        )
        .unwrap();
    }
    assert!(uses_log(&api));
    (temp, api, name)
}

/// What a fresh app process opens from the directory.
fn reopened(directory: &Path, name: &str) -> Result<VaultData, String> {
    let fresh = MobileVault::new(directory.into()).unwrap();
    unlock(&fresh, name)?;
    assert!(uses_log(&fresh), "the vault stays in transaction storage");
    Ok(data(&fresh).unwrap())
}

fn storage_files(directory: &Path, name: &str, suffix: &str) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(directory.join(format!("{name}.storage")))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(suffix))
        .collect();
    files.sort();
    files
}

#[test]
fn app_private_vaults_open_save_and_unlock_every_way() {
    let (temp, mut api, name) = app(3);
    let manifest = temp.path().join(&name);
    assert!(crate::encryption::is_storage_manifest(
        &fs::read(&manifest).unwrap()
    ));
    // Saves commit through the log; the manifest changes, the file count does not.
    update(&mut api, 1, "Edited", "edited-secret").unwrap();
    save(
        &mut api,
        "Added",
        "new",
        "added-secret",
        "https://example.invalid",
    )
    .unwrap();
    assert!(uses_log(&api));
    let expected = data(&api).unwrap();
    api.lock();
    unlock(&api, &name).unwrap();
    assert!(uses_log(&api));
    assert_eq!(data(&api).unwrap(), expected);
    assert_eq!(list(&mut api).unwrap()["total"], 4);
    assert_eq!(
        request(&api, json!({"op": "vaults"})).unwrap(),
        json!([name])
    );

    // Biometric material binds the data key and survives commits and
    // compaction; a biometric session saves through the log too.
    let material = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
    let biometric = json!({"op": "biometric_unlock", "vault": name, "material": material});
    api.lock();
    request(&api, biometric.clone()).unwrap();
    update(&mut api, 2, "From biometrics", "biometric-secret").unwrap();
    api.state()
        .with_unlocked(|vault, credentials| vault.compact_storage(credentials))
        .unwrap();
    let expected = data(&api).unwrap();
    api.lock();
    request(&api, biometric.clone()).unwrap();
    assert_eq!(data(&api).unwrap(), expected);
    assert_eq!(reopened(temp.path(), &name).unwrap(), expected);

    // The portable snapshot is a single file another device can import, and
    // the import converts to transaction storage on its first unlock; the
    // manifest itself is refused as a picked document.
    unlock(&api, &name).unwrap();
    let (_, snapshot) = api
        .call_binary(r#"{"op":"snapshot"}"#, Binary::content(None))
        .unwrap();
    let snapshot = snapshot.unwrap();
    crate::encryption::validate_vault_header(&snapshot).unwrap();
    let other = tempfile::tempdir().unwrap();
    let importer = MobileVault::new(other.path().into()).unwrap();
    let imported = importer
        .call_binary(r#"{"op":"import_vault"}"#, Binary::content(Some(snapshot)))
        .unwrap()
        .0["vault"]
        .as_str()
        .unwrap()
        .to_owned();
    unlock(&importer, &imported).unwrap();
    assert!(uses_log(&importer));
    assert_eq!(data(&importer).unwrap().items, expected.items);
    let picked = Zeroizing::new(fs::read(&manifest).unwrap());
    let error = importer
        .call_binary(r#"{"op":"import_vault"}"#, Binary::content(Some(picked)))
        .unwrap_err();
    assert!(error.contains(persistence::MANIFEST_IMPORT), "{error}");
    let backup = request(&api, json!({"op": "backup_create", "password": PASSWORD})).unwrap();
    let error = request(
        &importer,
        json!({"op": "import_vault", "data": backup["data"]}),
    )
    .unwrap_err();
    assert!(error.contains("restore it as a backup"), "{error}");
}

#[test]
fn biometric_material_binds_the_data_key_across_rewraps_until_a_rotation() {
    let temp = tempfile::tempdir().unwrap();
    let mut api = MobileVault::new(temp.path().into()).unwrap();
    let key = request(&api, json!({"op": "new_key_file"})).unwrap()["data"].clone();
    let name = request(&api, json!({"op": "create_key", "key_file": key})).unwrap()["vault"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(uses_log(&api));
    save(
        &mut api,
        "One",
        "u",
        "synthetic-secret",
        "https://example.invalid",
    )
    .unwrap();
    let material = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
    let biometric = json!({"op": "biometric_unlock", "vault": name, "material": material});
    api.lock();
    request(&api, biometric.clone()).unwrap();
    // Material for one vault never opens another, even beside it.
    let other = request(&api, json!({"op": "create", "password": PASSWORD})).unwrap()["vault"]
        .as_str()
        .unwrap()
        .to_owned();
    api.lock();
    let foreign = request(
        &api,
        json!({"op": "biometric_unlock", "vault": other, "material": material}),
    )
    .unwrap_err();
    assert!(foreign.contains("stale"), "{foreign}");
    assert!(data(&api).is_none());

    // A credential change rewraps the data key: the key file stops working,
    // the enrolled material keeps opening the vault.
    request(
        &api,
        json!({"op": "unlock", "vault": name, "key_file": key}),
    )
    .unwrap();
    request(&api, json!({"op": "rekey", "password": PASSWORD})).unwrap();
    assert!(
        request(
            &api,
            json!({"op": "unlock", "vault": name, "key_file": key}),
        )
        .is_err()
    );
    unlock(&api, &name).unwrap();
    update(&mut api, 1, "Rewrapped", "rewrapped-secret").unwrap();
    let expected = data(&api).unwrap();
    api.lock();
    request(&api, biometric.clone()).unwrap();
    assert_eq!(data(&api).unwrap(), expected);

    // Rotating the data key makes the material stale.
    api.lock();
    unlock(&api, &name).unwrap();
    // It needs the current password again and a confirmation.
    let expected = data(&api).unwrap();
    let wrong = json!({"op": "rotate_data_key", "password": "wrong", "confirmed": true});
    assert!(request(&api, wrong).unwrap_err().contains("does not open"));
    let rotate =
        |confirmed| json!({"op": "rotate_data_key", "password": PASSWORD, "confirmed": confirmed});
    assert!(request(&api, rotate(false)).is_err());
    let unchanged = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
    assert_eq!(unchanged, material, "a refused rotation changes nothing");
    request(&api, rotate(true)).unwrap();
    assert_eq!(data(&api).unwrap().items, expected.items);
    let expected = data(&api).unwrap();
    api.lock();
    let stale = request(&api, biometric).unwrap_err();
    assert!(stale.contains("stale"), "{stale}");
    assert!(data(&api).is_none());
    unlock(&api, &name).unwrap();
    assert_eq!(data(&api).unwrap(), expected);
    let fresh = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
    api.lock();
    request(
        &api,
        json!({"op": "biometric_unlock", "vault": name, "material": fresh}),
    )
    .unwrap();
    assert_eq!(data(&api).unwrap(), expected);
}

#[test]
fn tampered_truncated_and_missing_storage_files_fail_closed_on_unlock() {
    persistence::spill_frames(0);
    let (temp, mut api, name) = app(4);
    for id in 1..=3 {
        update(&mut api, id, &format!("Edited {id}"), "edited-secret").unwrap();
    }
    let expected = data(&api).unwrap();
    api.lock();
    let manifest = temp.path().join(&name);
    let checkpoint = storage_files(temp.path(), &name, ".checkpoint").remove(0);
    let log = storage_files(temp.path(), &name, ".log").remove(0);
    let original_log = fs::read(&log).unwrap();
    assert!(!original_log.is_empty(), "frames were spilled to the log");
    let flip = |path: &Path, at: usize| {
        let mut bytes = fs::read(path).unwrap();
        bytes[at] ^= 1;
        bytes
    };
    let cases = [
        (&manifest, flip(&manifest, 60)),
        (&manifest, fs::read(&manifest).unwrap()[..100].to_vec()),
        (&checkpoint, flip(&checkpoint, 100)),
        (&log, flip(&log, 3)),
        (&log, original_log[..original_log.len() - 1].to_vec()),
        (&log, Vec::new()),
    ];
    for (index, (path, bytes)) in cases.into_iter().enumerate() {
        let saved = fs::read(path).unwrap();
        fs::write(path, bytes).unwrap();
        assert!(unlock(&api, &name).is_err(), "case {index} opened");
        assert!(data(&api).is_none(), "case {index} left a session");
        fs::write(path, saved).unwrap();
        unlock(&api, &name).unwrap();
        assert_eq!(data(&api).unwrap(), expected, "case {index} restored");
        api.lock();
    }
    fs::remove_file(&checkpoint).unwrap();
    assert!(unlock(&api, &name).is_err());
    persistence::spill_frames(TAIL_BYTES);
}

#[test]
fn a_stale_app_session_cannot_overwrite_a_newer_commit() {
    let (temp, mut first, name) = app(3);
    let mut second = MobileVault::new(temp.path().into()).unwrap();
    unlock(&second, &name).unwrap();
    update(&mut first, 1, "First writer", "first-secret").unwrap();
    let before = data(&second).unwrap();
    let error = update(&mut second, 2, "Stale writer", "stale-secret").unwrap_err();
    assert!(error.contains("changed outside this session"), "{error}");
    assert_eq!(
        data(&second).unwrap(),
        before,
        "a refused save changes nothing"
    );
    assert_eq!(reopened(temp.path(), &name).unwrap(), data(&first).unwrap());
    // Reopening picks up the newer commit and saves on top of it.
    second.lock();
    unlock(&second, &name).unwrap();
    update(&mut second, 2, "After reopen", "reopened-secret").unwrap();
    assert_eq!(
        reopened(temp.path(), &name).unwrap(),
        data(&second).unwrap()
    );
}

/// A failure at every storage boundary of an app save (frame kept in the
/// manifest, spilled to the log, and a compaction): the disk opens as one
/// complete state equal to the session's, and the session keeps saving.
#[test]
fn every_storage_fault_during_an_app_save_leaves_one_complete_state() {
    for (label, tail) in [
        ("embed", TAIL_BYTES),
        ("append", 0),
        ("compact", TAIL_BYTES),
    ] {
        persistence::spill_frames(tail);
        let mut boundaries = None;
        let mut at = 0;
        while boundaries.is_none_or(|count| at <= count) {
            let (temp, mut api, name) = app(3);
            let old = data(&api).unwrap();
            let fault = boundaries.map(|_| at);
            let (result, reached) = persistence::with_storage_fault(fault, || {
                if label == "compact" {
                    api.state()
                        .with_unlocked(|vault, credentials| vault.compact_storage(credentials))
                        .map(|()| json!({}))
                } else {
                    update(&mut api, 1, "Changed", "changed-secret")
                }
            });
            let context = format!("{label} fault {fault:?}: {result:?}");
            if fault.is_none() {
                result.unwrap();
                boundaries = Some(reached);
                continue;
            }
            at += 1;
            let memory = data(&api).unwrap_or_else(|| panic!("{context}: session ended"));
            // Only a committed-but-not-durable failure may keep the change.
            if let Err(error) = &result
                && label != "compact"
                && !error.contains("durability")
            {
                assert_eq!(memory, old, "{context}");
            }
            let disk = reopened(temp.path(), &name)
                .unwrap_or_else(|error| panic!("{context}: reopen failed: {error}"));
            assert_eq!(disk, memory, "{context}");
            update(&mut api, 2, "Recovered", "recovered-secret")
                .unwrap_or_else(|error| panic!("{context}: next save failed: {error}"));
            assert_eq!(
                reopened(temp.path(), &name).unwrap(),
                data(&api).unwrap(),
                "{context}: after recovery"
            );
        }
        assert!(
            boundaries.unwrap() >= 3,
            "{label} has injectable boundaries"
        );
    }
    persistence::spill_frames(TAIL_BYTES);
}

#[test]
fn deleting_rekeying_and_restoring_respect_the_whole_layout() {
    let (temp, api, name) = app(2);
    // A backup restores as a new vault in transaction storage (fresh
    // identity) beside the layout, which it leaves untouched.
    let manifest = fs::read(temp.path().join(&name)).unwrap();
    let backup =
        request(&api, json!({"op": "backup_create", "password": PASSWORD})).unwrap()["data"]
            .clone();
    let restore = json!({"op": "restore_backup", "password": PASSWORD, "data": backup});
    let restored = request(&api, restore).unwrap()["vault"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(restored, name);
    assert!(crate::encryption::is_storage_manifest(
        &fs::read(temp.path().join(&restored)).unwrap()
    ));
    assert_eq!(fs::read(temp.path().join(&name)).unwrap(), manifest);
    unlock(&api, &name).unwrap();

    // Rekey keeps the layout; the recovery copy is a portable snapshot under
    // the old credentials, converted when it is unlocked.
    let replacement = "Replacement-Lantern-Quartz-9274!";
    request(&api, json!({"op": "rekey", "password": replacement})).unwrap();
    let fresh = MobileVault::new(temp.path().into()).unwrap();
    request(
        &fresh,
        json!({"op": "unlock", "vault": name, "password": replacement}),
    )
    .unwrap();
    assert!(uses_log(&fresh));
    assert_eq!(
        request(&fresh, json!({"op": "rekey_recovery"})).unwrap()["copies"],
        1
    );
    let copy = request(&fresh, json!({"op": "vaults"}))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_owned())
        .find(|other| other.starts_with(tools::REKEY_RECOVERY_PREFIX))
        .unwrap();
    let old = MobileVault::new(temp.path().into()).unwrap();
    unlock(&old, &copy).unwrap();
    assert!(uses_log(&old));
    old.lock();

    // Deleting removes the manifest, its storage directory and snapshot.
    request(&fresh, json!({"op": "delete_vault", "confirmed": true})).unwrap();
    assert!(!temp.path().join(&name).exists());
    assert!(!temp.path().join(format!("{name}.storage")).exists());
    let stem = name.trim_end_matches(".enc");
    assert!(!temp.path().join(format!("{stem}.snapshot")).exists());
    let mut left = vec![copy, restored];
    left.sort();
    assert_eq!(
        request(&fresh, json!({"op": "vaults"})).unwrap(),
        json!(left)
    );
}

/// Run with `PM_BENCH_SIZES=1000,10000`: biometric unlock (cached key, no
/// KDF) with one read against the reference route's two, and a one-item save
/// in transaction storage.
#[test]
#[ignore = "opt-in Android storage workload; see docs/development.md#performance-benchmarks"]
fn mobile_storage_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        // Fixture files are written outside the timings, under the cached
        // credentials of a created vault (one KDF).
        let (temp, api) = created_vault();
        let mut key = api.state().session.credentials().unwrap().clone();
        api.lock();
        let entries = (1..=size)
            .map(|id| VaultEntry {
                id,
                name: format!("Synthetic account {id:06}"),
                username: Some(format!("person-{id}@example.invalid")),
                password: format!("synthetic-password-{id:06}").into(),
                url: Some(format!("https://service-{id}.example.invalid/login")),
                notes: Some("synthetic note".into()),
                created: "2026-01-01T00:00:00Z".into(),
                modified: "2026-01-01T00:00:00Z".into(),
            })
            .collect();
        let mut vault = Vault::from_entries(entries, None);
        let name = format!("{}.enc", hex::encode(vault.vault_id()));
        vault.install_new(temp.path(), &name, &mut key).unwrap();
        drop(vault);
        unlock(&api, &name).unwrap();
        let material = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
        let biometric = json!({"op": "biometric_unlock", "vault": name, "material": material});
        config.measure(
            "mobile",
            "biometric_unlock_before",
            size,
            || (),
            |_| super::latency_tests::reference(|| keyed(&api, biometric.clone()).unwrap()),
        );
        config.measure(
            "mobile",
            "biometric_unlock_after",
            size,
            || (),
            |_| keyed(&api, biometric.clone()).unwrap(),
        );
        let mut counter = 0u64;
        let mut save_one = |api: &MobileVault| {
            counter += 1;
            let command = ServerCommand::Update(change(1, &format!("Renamed {counter}"), "pw"));
            request(api, json!({"op": "vault", "command": command})).unwrap()
        };
        unlock(&api, &name).unwrap();
        config.measure(
            "mobile",
            "save_one_transaction_log",
            size,
            || (),
            |_| save_one(&api),
        );
        // Biometric unlock after a commit (manifest, checkpoint, log).
        let material = request(&api, json!({"op": "biometric_material"})).unwrap()["data"].clone();
        let biometric = json!({"op": "biometric_unlock", "vault": name, "material": material});
        config.measure(
            "mobile",
            "biometric_unlock_transaction_log",
            size,
            || (),
            |_| keyed(&api, biometric.clone()).unwrap(),
        );
    }
}
