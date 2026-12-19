#![no_main]
use password_manager::encryption::{
    decrypt_file, synthetic_session, try_encrypt_file_in_place, validate_vault_header,
};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    // Always use cached synthetic sessions: a hostile header must never reach
    // Argon2 in the fuzzer (only allowlisted profile bytes parse at all).
    let _ = validate_vault_header(data);
    let _ = decrypt_file(&mut synthetic_session(42, true), data);
    let mut encrypted =
        try_encrypt_file_in_place(&mut synthetic_session(42, true), data.to_vec()).unwrap();
    let plaintext = decrypt_file(&mut synthetic_session(42, true), &encrypted).unwrap();
    assert_eq!(plaintext.as_slice(), data);
    // Mutate every region over successive inputs: format, kind, key block
    // (profile, salt, wrapped key), nonce, ciphertext, and authentication tag.
    let index = data.first().copied().unwrap_or(0) as usize % encrypted.len();
    encrypted[index] ^= 1;
    assert!(decrypt_file(&mut synthetic_session(42, true), &encrypted).is_err());
});
