use super::*;
use std::fs;

// These tests never saturate the derivation budget, so every confirmation
// checks the credential; these shadow the fallible versions.
fn password_matches(credentials: &VaultCredentials, password: &str) -> bool {
    super::password_matches(credentials, password).unwrap()
}
fn credentials_match(credentials: &VaultCredentials, key: &PasswordType) -> bool {
    super::credentials_match(credentials, key).unwrap()
}

#[test]
fn a_saturated_derivation_budget_is_a_retryable_conflict_not_a_wrong_key() {
    assert_eq!(VaultError::from(DecryptError::Busy), VaultError::Busy);
    assert_eq!(VaultError::Busy.to_string(), crate::kdf::BUSY);
    assert!(!VaultError::Busy.committed());
}

fn password(text: &str) -> VaultCredentials {
    VaultCredentials::from(PasswordType::Password(text.into()))
}
fn data_key(credentials: &VaultCredentials) -> [u8; 32] {
    match credentials {
        VaultCredentials::Session { data_key, .. } => *data_key,
        _ => panic!("expected a session"),
    }
}
/// Offset of the key block's salt in a format-3 header.
const SALT_OFFSET: usize = 8 + 1 + 1 + 1;

#[test]
fn owned_argon2_memory_matches_the_reference_and_rejects_invalid_salts() {
    let password = " synthetic password 🔐 ";
    let salt = b"synthetic salt!!";
    for (memory, iterations, parallelism) in [(32, 1, 1), (33, 2, 2)] {
        let params = Params::new(memory, iterations, parallelism, Some(32)).unwrap();
        let mut expected = [0; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), salt, &mut expected)
            .unwrap();
        assert_eq!(
            *argon2id(password.as_bytes(), salt, (memory, iterations, parallelism)).unwrap(),
            expected
        );
        assert!(
            argon2id(
                password.as_bytes(),
                b"short",
                (memory, iterations, parallelism)
            )
            .is_err()
        );
    }
}
#[cfg(unix)]
#[test]
fn key_creation_permissions_subprocess_helper() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(path) = std::env::var("PM_TEST_NEW_KEY_PATH") else {
        return;
    };
    let path = std::path::Path::new(&path);
    let file = create_key_file(path).unwrap();
    // Inspect before protect_key_file or the first secret byte is written.
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    protect_key_file(&file, path).unwrap();
    assert!(
        create_key_file(path).is_err(),
        "must never replace an existing key"
    );
}

#[cfg(unix)]
#[test]
fn keys_are_private_at_creation_even_with_a_permissive_umask() {
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new("sh")
        .args(["-c", "umask 000; exec \"$@\"", "sh"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "encryption::test::key_creation_permissions_subprocess_helper",
        ])
        .env("PM_TEST_NEW_KEY_PATH", directory.path().join("new.key"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "windows")]
#[test]
fn windows_key_writer_prevents_readers_until_the_private_acl_is_installed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("new.key");
    let mut file = create_key_file(&path).unwrap();
    assert!(fs::File::open(&path).is_err());
    protect_key_file(&file, &path).unwrap();
    file.write_all(b"synthetic-key").unwrap();
    assert!(fs::File::open(&path).is_err());
    drop(file);
    assert_eq!(fs::read(&path).unwrap(), b"synthetic-key");
}

#[test]
fn new_master_passwords_require_length_and_strength() {
    assert!(validate_new_password("").is_err());
    assert!(validate_new_password("thirteen-char").is_err());
    assert!(validate_new_password("aaaaaaaaaaaaaa").is_err());
    assert!(validate_new_password("password-password-password").is_err());
    assert!(validate_new_password("Cedar-Lantern-Quartz-9274!").is_ok());
}

#[test]
fn new_vaults_get_a_random_data_key_wrapped_by_a_salted_credential_key() {
    let plaintext = b"same plaintext";
    let mut first = password("test123");
    let mut second = password("test123");
    let e1 = try_encrypt_file_in_place(&mut first, plaintext.to_vec()).unwrap();
    let e2 = try_encrypt_file_in_place(&mut second, plaintext.to_vec()).unwrap();
    let e3 = try_encrypt_file_in_place(&mut first, plaintext.to_vec()).unwrap();
    assert_ne!(
        data_key(&first),
        data_key(&second),
        "every vault has its own data key"
    );
    assert_ne!(
        &e1[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        &e2[SALT_OFFSET..SALT_OFFSET + SALT_LEN]
    );
    assert_eq!(
        &e1[10..10 + KEY_BLOCK_LEN],
        &e3[10..10 + KEY_BLOCK_LEN],
        "a session keeps its key block"
    );
    assert_ne!(e1, e3, "every write still requires a fresh nonce");
    assert_eq!(e1[8], FORMAT_VERSION);
    assert_eq!(e1[9], KIND_SNAPSHOT);
    assert_eq!(e1[10], KdfProfile::Test.id());
    for (label, plaintext) in [
        ("ordinary", b"this is a test".to_vec()),
        ("empty", Vec::new()),
        ("large", vec![0u8; 10000]),
    ] {
        let encrypted = try_encrypt_file_in_place(&mut first, plaintext.clone()).unwrap();
        for mut credential in [first.clone(), password("test123")] {
            assert_eq!(
                *decrypt_file(&mut credential, &encrypted).unwrap(),
                plaintext,
                "{label}"
            );
            assert!(same_session(&credential, &first), "{label}");
        }
    }
}

#[test]
fn in_place_encryption_reuses_a_sufficiently_sized_buffer() {
    let expected = b"plaintext kept in the original allocation";
    // Room for the header, tag and padding to the size bucket.
    let mut plaintext = Vec::with_capacity(expected.len() + snapshot_overhead(expected.len()));
    plaintext.extend_from_slice(expected);
    let allocation = plaintext.as_ptr();
    let mut pass = password("test123");
    let encrypted = try_encrypt_file_in_place(&mut pass, plaintext).unwrap();
    assert_eq!(encrypted.as_ptr(), allocation);
    assert_eq!(
        decrypt_file(&mut pass, &encrypted).unwrap().as_slice(),
        expected
    );
    assert_eq!(
        encrypted.len(),
        SNAPSHOT_PAD_FLOOR,
        "padded to the smallest bucket"
    );
}

#[test]
fn padding_buckets_bound_the_overhead_and_round_trip() {
    let cap = 1 << 30;
    let mut previous = 0;
    for len in [
        0,
        1,
        1000,
        65_535,
        65_536,
        65_537,
        100_000,
        1 << 20,
        (1 << 20) + 1,
        5 << 20,
    ] {
        let padded = padded_len(len, SNAPSHOT_PAD_FLOOR, cap);
        assert!(padded >= len && padded >= SNAPSHOT_PAD_FLOOR, "{len}");
        // At most a quarter above the floor: four buckets per doubling.
        if len >= SNAPSHOT_PAD_FLOOR {
            assert!(padded - len <= len / 4 + 1, "{len} -> {padded}");
        }
        assert!(padded >= previous);
        previous = padded;
    }
    // Lengths in one bucket are indistinguishable.
    assert_eq!(
        padded_len(70_000, SNAPSHOT_PAD_FLOOR, cap),
        padded_len(80_000, SNAPSHOT_PAD_FLOOR, cap)
    );
    assert_eq!(padded_len(cap - 2, SNAPSHOT_PAD_FLOOR, cap), cap);
    let mut buffer = SecretBuffer::with_capacity(16);
    buffer.extend_from_slice(b"record\x80");
    pad(&mut buffer, 40, DELTA_PAD_FLOOR);
    assert_eq!(buffer.len() + 40, DELTA_PAD_FLOOR);
    assert_eq!(unpadded_len(&buffer), Some(7));
    assert_eq!(unpadded_len(&[0; 8]), None);
}

#[test]
fn key_file_round_trips_preserve_derivation_and_enforce_file_limits() {
    crate::file::init_test_data_dir();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.key");
    let key = path.to_str().unwrap();
    let key_file = || VaultCredentials::from(PasswordType::Key(key.into()));
    try_keyfile_master_key(key, true).unwrap();
    for (label, bytes) in [
        ("generated key", fs::read(&path).unwrap()),
        (
            "maximum-size external key",
            vec![7; MAX_KEY_FILE_BYTES as usize],
        ),
    ] {
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            try_keyfile_master_key(key, false).unwrap(),
            master_key_from_keyfile(&bytes),
            "{label}"
        );
        let plaintext = b"this is a test";
        let encrypted = try_encrypt_file_in_place(&mut key_file(), plaintext.to_vec()).unwrap();
        assert_eq!(
            decrypt_file(&mut key_file(), &encrypted)
                .unwrap()
                .as_slice(),
            plaintext,
            "{label}"
        );
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_KEY_FILE_BYTES + 1)
        .unwrap();
    assert!(
        try_keyfile_master_key(key, false)
            .unwrap_err()
            .contains("byte limit")
    );
    assert!(
        try_keyfile_master_key(directory.path().to_str().unwrap(), false)
            .unwrap_err()
            .contains("regular file")
    );
}

#[test]
fn key_file_bytes_open_what_a_key_file_path_wrote() {
    crate::file::init_test_data_dir();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bytes.key");
    try_keyfile_master_key(path.to_str().unwrap(), true).unwrap();
    let mut by_path = VaultCredentials::from(PasswordType::Key(path.to_str().unwrap().into()));
    let encrypted = try_encrypt_file_in_place(&mut by_path, b"payload".to_vec()).unwrap();
    let mut by_bytes = keyfile_bytes_credentials(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        decrypt_file(&mut by_bytes, &encrypted).unwrap().as_slice(),
        b"payload"
    );
    assert!(same_session(&by_bytes, &by_path));
    assert!(keyfile_bytes_credentials(&[]).is_err());
    assert!(keyfile_bytes_credentials(&vec![1; MAX_KEY_FILE_BYTES as usize + 1]).is_err());
    // A key file never opens a password vault, and no password opens a key-file vault.
    let mut keyed = keyfile_bytes_credentials(b"other key").unwrap();
    let encrypted_password = try_encrypt_file_in_place(&mut password("pw"), b"x".to_vec()).unwrap();
    assert_eq!(
        decrypt_file(&mut keyed.clone(), &encrypted_password).unwrap_err(),
        DecryptError::WrongKey
    );
    assert_eq!(
        decrypt_file(&mut password("pw"), &encrypted).unwrap_err(),
        DecryptError::WrongKey
    );
    keyed.zeroize();
}

#[test]
fn decryption_rejects_wrong_credentials_invalid_headers_and_modified_bytes() {
    let mut pass = password("test123");
    let encrypted = try_encrypt_file_in_place(&mut pass, b"sensitive vault data".to_vec()).unwrap();
    assert_eq!(
        decrypt_file(&mut password("wrong-password"), &encrypted).unwrap_err(),
        DecryptError::WrongKey
    );
    // A different data key with this key block authenticates nothing.
    let mut stranger = data_key_session(&encrypted, [9; 32]).unwrap();
    assert_eq!(
        decrypt_file(&mut stranger, &encrypted).unwrap_err(),
        DecryptError::WrongKey
    );
    for (label, invalid) in [
        ("truncated header", b"short".as_slice()),
        ("unversioned data", &[0; HEADER_LEN + 16]),
    ] {
        assert!(
            decrypt_file(&mut password("test123"), invalid).is_err(),
            "{label}"
        );
    }
    // Every header byte is authenticated: the key block by its wrap, the
    // whole header as the payload's associated data.
    for offset in (8..HEADER_LEN).step_by(7).chain([HEADER_LEN - 1]) {
        let mut tampered = encrypted.clone();
        tampered[offset] ^= 1;
        assert!(
            decrypt_file(&mut pass.clone(), &tampered).is_err(),
            "header byte {offset}"
        );
        assert!(
            decrypt_file(&mut password("test123"), &tampered).is_err(),
            "header byte {offset}"
        );
    }
    let mut tampered = encrypted.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        decrypt_file(&mut pass, &tampered).is_err(),
        "modified authentication tag"
    );
    assert!(
        decrypt_file(&mut pass, &encrypted[..encrypted.len() - 1]).is_err(),
        "truncated"
    );
    // A manifest is not a portable snapshot, and the reverse.
    let manifest = encrypt_storage_manifest(&pass, b"manifest").unwrap();
    assert!(is_storage_manifest(&manifest) && !is_storage_manifest(&encrypted));
    assert!(decrypt_file(&mut pass.clone(), &manifest).is_err());
    assert!(decrypt_storage_manifest(&mut pass.clone(), &encrypted).is_err());
    assert_eq!(
        decrypt_storage_manifest(&mut pass.clone(), &manifest)
            .unwrap()
            .as_slice(),
        b"manifest"
    );
    assert_eq!(validate_vault_header(&manifest), Err(MANIFEST_NOT_PORTABLE));
    assert!(validate_stored_vault_header(&manifest).is_ok());
}

#[test]
fn unsupported_profiles_and_older_formats_are_refused_before_any_allocation() {
    let mut pass = password("test123");
    let encrypted = try_encrypt_file_in_place(&mut pass, b"data".to_vec()).unwrap();
    let before = ARGON2_ALLOCATIONS.get();
    for profile in [2u8, 3, 0x7f, 0xff] {
        let mut hostile = encrypted.clone();
        hostile[10] = profile;
        assert_eq!(
            decrypt_file(&mut password("test123"), &hostile).unwrap_err(),
            DecryptError::Invalid("unsupported vault KDF profile"),
            "profile {profile}"
        );
        assert!(validate_vault_header(&hostile).is_err());
    }
    // Formats 1 and 2 carried raw Argon2 parameters (up to 1 GiB) in the header.
    for version in [1u8, 2] {
        let mut legacy = encrypted.clone();
        legacy[8] = version;
        legacy[10..14].copy_from_slice(&(1024u32 * 1024).to_be_bytes());
        assert_eq!(
            decrypt_file(&mut password("test123"), &legacy).unwrap_err(),
            DecryptError::Invalid(LEGACY_FORMAT)
        );
    }
    let mut newer = encrypted.clone();
    newer[8] = 4;
    let error = validate_vault_header(&newer).unwrap_err();
    assert!(error.contains("newer release"), "{error}");
    assert_eq!(
        ARGON2_ALLOCATIONS.get(),
        before,
        "no hostile header reached Argon2"
    );
    // The allowlisted profile does run.
    decrypt_file(&mut password("test123"), &encrypted).unwrap();
    assert_eq!(ARGON2_ALLOCATIONS.get(), before + 1);
    // Production builds know only the key-file and 64 MiB Argon2id profiles.
    assert_eq!(KdfProfile::Argon2idV1.argon2(), Some((64 * 1024, 3, 4)));
    assert_eq!(KdfProfile::from_id(1), Some(KdfProfile::Argon2idV1));
    assert_eq!(KdfProfile::KeyFile.argon2(), None);
}

#[test]
fn rewrap_keeps_the_data_key_and_only_the_new_credential_opens_the_new_block() {
    let mut old = password("old-password");
    let before = try_encrypt_file_in_place(&mut old, b"payload".to_vec()).unwrap();
    let new = rewrap(&old, &password("new-password")).unwrap();
    assert!(same_data_key(&old, &new));
    assert!(!same_session(&old, &new), "a new key block");
    let after = try_encrypt_file_in_place(&mut new.clone(), b"payload".to_vec()).unwrap();
    assert!(decrypt_file(&mut password("old-password"), &after).is_err());
    let mut reopened = password("new-password");
    decrypt_file(&mut reopened, &after).unwrap();
    assert!(same_session(&reopened, &new));
    // A session holding the data key reads either wrapping and adopts the file's.
    let mut session = old.clone();
    decrypt_file(&mut session, &after).unwrap();
    assert!(same_session(&session, &new));
    decrypt_file(&mut session, &before).unwrap();
    assert!(same_session(&session, &old));
    // Subkeys depend only on the data key.
    assert_eq!(
        *subkey(&old, Purpose::SyncDelta, b"id").unwrap(),
        *subkey(&new, Purpose::SyncDelta, b"id").unwrap()
    );
    assert!(password_matches(&new, "new-password") && !password_matches(&new, "old-password"));
}

#[test]
fn rotation_needs_the_sessions_own_credential_and_replaces_the_data_key() {
    let mut session = password("rotate-me");
    try_encrypt_file_in_place(&mut session, b"payload".to_vec()).unwrap();
    assert!(rotate(&session, &PasswordType::Password("wrong".into()).into()).is_err());
    let rotated = rotate(&session, &PasswordType::Password("rotate-me".into()).into()).unwrap();
    assert!(!same_data_key(&session, &rotated));
    assert!(password_matches(&rotated, "rotate-me"));
    let encrypted = try_encrypt_file_in_place(&mut rotated.clone(), b"new".to_vec()).unwrap();
    assert!(
        decrypt_file(&mut session.clone(), &encrypted).is_err(),
        "the old data key is useless"
    );
}

#[test]
fn subkeys_are_independent_per_purpose_and_context() {
    let session = synthetic_session(3, true);
    let mut seen = std::collections::HashSet::new();
    for purpose in Purpose::ALL {
        for context in [&b""[..], b"a", b"b"] {
            assert!(
                seen.insert(*subkey(&session, purpose, context).unwrap()),
                "{purpose:?}"
            );
        }
    }
    assert!(seen.insert(*subkey(&synthetic_session(4, true), Purpose::Snapshot, b"").unwrap()));
    assert!(subkey(&VaultCredentials::Locked, Purpose::Snapshot, b"").is_err());
}

#[test]
fn a_session_reverifies_only_its_own_password_or_key_file() {
    crate::file::init_test_data_dir();
    let mut session = password("reverify-test-pass");
    try_encrypt_file_in_place(&mut session, b"payload".to_vec()).unwrap();
    assert!(password_session(&session));
    assert!(password_matches(&session, "reverify-test-pass"));
    assert!(!password_matches(&session, "reverify-test-Pass"));
    assert!(!password_matches(&session, ""));
    assert!(!password_matches(
        &VaultCredentials::Locked,
        "reverify-test-pass"
    ));

    let directory = tempfile::tempdir().unwrap();
    let key = |name: &str| {
        let path = directory.path().join(name);
        try_keyfile_master_key(path.to_str().unwrap(), true).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let (own, other) = (key("own.key"), key("other.key"));
    let mut keyed = VaultCredentials::from(PasswordType::Key(own.clone()));
    try_encrypt_file_in_place(&mut keyed, b"payload".to_vec()).unwrap();
    assert!(!password_session(&keyed));
    assert!(credentials_match(&keyed, &PasswordType::Key(own.clone())));
    assert!(!credentials_match(&keyed, &PasswordType::Key(other)));
    assert!(!credentials_match(
        &keyed,
        &PasswordType::Key(directory.path().join("missing.key").display().to_string())
    ));
    assert!(!credentials_match(
        &keyed,
        &PasswordType::Password("anything".into())
    ));
    assert!(!credentials_match(
        &VaultCredentials::Locked,
        &PasswordType::Key(own.clone())
    ));
    // A key file never confirms a password vault.
    assert!(!credentials_match(&session, &PasswordType::Key(own)));
    // Synthetic fixture blocks open with no credential.
    assert!(!password_matches(&synthetic_session(1, true), "anything"));
}

#[test]
fn production_profile_round_trips_through_the_kdf_budget() {
    with_test_kdf_profile(KdfProfile::Argon2idV1, || {
        let mut session = password("Cedar-Lantern-Quartz-9274!");
        let encrypted = try_encrypt_file_in_place(&mut session, b"payload".to_vec()).unwrap();
        assert_eq!(encrypted[10], KdfProfile::Argon2idV1.id());
        let mut reopened = password("Cedar-Lantern-Quartz-9274!");
        assert_eq!(
            decrypt_file(&mut reopened, &encrypted).unwrap().as_slice(),
            b"payload"
        );
    });
}

fn generation_of(credentials: &VaultCredentials) -> u64 {
    key_block(credentials).unwrap().generation()
}

/// A new vault starts at credential generation 1; every rewrap and rotation
/// takes the next one. The generation is bound into the wrap's associated
/// data, so a block relabeled with another generation no longer opens.
#[test]
fn credential_changes_advance_an_authenticated_generation() {
    let mut first = password("generation-one");
    try_encrypt_file_in_place(&mut first, b"payload".to_vec()).unwrap();
    assert_eq!(generation_of(&first), 1);
    let second = rewrap(&first, &password("generation-two")).unwrap();
    assert_eq!(generation_of(&second), 2);
    let third = rotate(
        &second,
        &PasswordType::Password("generation-two".into()).into(),
    )
    .unwrap();
    assert_eq!(generation_of(&third), 3);
    assert!(password_matches(&third, "generation-two"));

    let VaultCredentials::Session {
        data_key,
        key_block,
    } = &second
    else {
        unreachable!()
    };
    let mut relabeled = *key_block;
    relabeled.0[SALT_AT - 1] ^= 1;
    assert_eq!(relabeled.generation(), 3);
    let relabeled = VaultCredentials::Session {
        data_key: *data_key,
        key_block: relabeled,
    };
    assert!(
        !password_matches(&relabeled, "generation-two"),
        "the generation is authenticated by the wrap"
    );
    // Generation 0 is never written, and a header naming it is refused.
    let mut zero = *key_block;
    zero.0[1..SALT_AT].fill(0);
    assert!(KeyBlock::parse(&zero.0).is_err());
}

/// Two copies of one vault share the data key across a rewrap, yet a server
/// cannot splice one copy's payload onto the other's key block: the payload
/// is sealed with the whole header (magic, format, kind, key block with its
/// generation, nonce) as its associated data, so any such splice fails
/// authentication under either set of credentials.
#[test]
fn a_payload_cannot_be_spliced_onto_another_copys_key_block() {
    let mut older = password("splice-older");
    let x = try_encrypt_file_in_place(&mut older, b"older payload".to_vec()).unwrap();
    let mut newer = rewrap(&older, &password("splice-newer")).unwrap();
    let y = try_encrypt_file_in_place(&mut newer, b"newer payload".to_vec()).unwrap();
    let key_block = 10..10 + KEY_BLOCK_LEN;
    // Y's key block (generation 2) on X's payload, and the reverse.
    for (header_from, payload_from) in [(&y, &x), (&x, &y)] {
        let mut spliced = payload_from.clone();
        spliced[key_block.clone()].copy_from_slice(&header_from[key_block.clone()]);
        for (name, credentials) in [
            ("splice-older", &mut password("splice-older")),
            ("splice-newer", &mut password("splice-newer")),
            ("session", &mut newer.clone()),
        ] {
            assert!(
                decrypt_file(credentials, &spliced).is_err(),
                "a spliced copy opened with {name}"
            );
        }
    }
    // The genuine copies open, the newer only with the newer password.
    assert!(decrypt_file(&mut password("splice-older"), &x).is_ok());
    assert!(decrypt_file(&mut password("splice-newer"), &y).is_ok());
    assert!(decrypt_file(&mut password("splice-older"), &y).is_err());
}

/// The merge rule every device applies to two key blocks of one vault.
#[test]
fn the_higher_generation_wins_and_a_tie_goes_to_the_larger_digest_on_both_sides() {
    let one = key_block(&{
        let mut session = password("one");
        ensure_session(&mut session).unwrap();
        session
    })
    .unwrap();
    let base = VaultCredentials::Session {
        data_key: [5; 32],
        key_block: one,
    };
    let left = key_block(&rewrap(&base, &password("left")).unwrap()).unwrap();
    let right = key_block(&rewrap(&base, &password("right")).unwrap()).unwrap();
    assert_eq!(KeyChoice::between(&one, &one), KeyChoice::Same);
    assert_eq!(
        KeyChoice::between(&one, &left),
        KeyChoice::Cloud { concurrent: false }
    );
    assert_eq!(
        KeyChoice::between(&left, &one),
        KeyChoice::Local { concurrent: false }
    );
    let (winner, loser) = if left.digest() > right.digest() {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(
        KeyChoice::between(&winner, &loser),
        KeyChoice::Local { concurrent: true }
    );
    assert_eq!(
        KeyChoice::between(&loser, &winner),
        KeyChoice::Cloud { concurrent: true },
        "both devices pick the same block"
    );
}
