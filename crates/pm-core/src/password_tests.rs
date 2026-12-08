use super::*;
use rand::rngs::StdRng;

#[test]
fn test_generate_password_length_and_character_classes() {
    const CHARSET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+";
    // Below, at, and above the four-class boundary, plus typical and maximum lengths.
    let options = PasswordOptions {
        exclude_ambiguous: false,
        ..PasswordOptions::default()
    };
    for len in [1, 3, 4, 5, 12, 32, u8::MAX] {
        let pass = generate_password_with_rng(len, &options, &mut rand::rng()).unwrap();
        assert_eq!(pass.len(), len as usize, "length {len}");
        assert!(
            pass.bytes().all(|byte| CHARSET.contains(&byte)),
            "charset at length {len}"
        );
        if len >= 4 {
            assert!(
                pass.chars().any(|c| c.is_ascii_uppercase()),
                "uppercase at length {len}"
            );
            assert!(
                pass.chars().any(|c| c.is_ascii_lowercase()),
                "lowercase at length {len}"
            );
            assert!(
                pass.chars().any(|c| c.is_ascii_digit()),
                "digits at length {len}"
            );
            assert!(
                pass.chars().any(|c| "!@#$%^&*-_=+".contains(c)),
                "symbols at length {len}"
            );
        }
    }
}

#[test]
fn seeded_generation_is_reproducible_and_advances_between_passwords() {
    let mut first = StdRng::seed_from_u64(42);
    let mut second = StdRng::seed_from_u64(42);
    let options = PasswordOptions::default();
    assert_eq!(
        generate_password_with_rng(64, &options, &mut first).unwrap(),
        generate_password_with_rng(64, &options, &mut second).unwrap()
    );
    let mut rng = StdRng::seed_from_u64(7);
    let options = PasswordOptions::default();
    let first = generate_password_with_rng(32, &options, &mut rng).unwrap();
    let second = generate_password_with_rng(32, &options, &mut rng).unwrap();
    assert_ne!(first, second);
}

#[test]
fn test_custom_character_classes_and_ambiguous_filter() {
    let password = generate_password_with_options(
        100,
        &PasswordOptions {
            uppercase: false,
            lowercase: false,
            digits: true,
            symbols: None,
            exclude_ambiguous: true,
        },
    )
    .unwrap();
    assert!(password.bytes().all(|byte| byte.is_ascii_digit()));
    assert!(!password.contains('0'));
    assert!(!password.contains('1'));
}

#[test]
fn invalid_or_empty_character_sets_are_rejected() {
    let no_characters = PasswordOptions {
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: None,
        exclude_ambiguous: false,
    };
    for (label, length, options) in [
        ("zero length", 0, PasswordOptions::default()),
        ("below the shared minimum", 7, PasswordOptions::default()),
        ("disabled classes", 16, PasswordOptions { ..no_characters }),
        (
            "empty symbols",
            16,
            PasswordOptions {
                symbols: Some(""),
                ..no_characters
            },
        ),
        (
            "non-ASCII symbols",
            16,
            PasswordOptions {
                symbols: Some("🔐"),
                ..no_characters
            },
        ),
    ] {
        assert!(
            generate_password_with_options(length, &options).is_err(),
            "{label}"
        );
    }
}

#[test]
fn short_passwords_still_use_only_the_requested_characters() {
    let symbols_only = PasswordOptions {
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: Some("xy"),
        exclude_ambiguous: false,
    };
    for length in 1..=3 {
        let password = generate_password_with_rng(length, &symbols_only, &mut rand::rng()).unwrap();
        assert_eq!(password.len(), length as usize);
        assert!(password.bytes().all(|byte| matches!(byte, b'x' | b'y')));
    }
}

#[test]
fn test_passphrase_word_count_and_separator() {
    let phrase = generate_passphrase(6, ".").unwrap();
    assert_eq!(phrase.split('.').count(), 6);
    assert!(generate_passphrase(0, "-").is_err());
    assert!(generate_passphrase(2, "-").is_err());
    assert!(generate_passphrase(65, "-").is_err());
    assert!(generate_passphrase(3, "\n").is_err());
    assert!(generate_passphrase(3, "\r\n").is_err());
    assert!(generate_passphrase(3, &"-".repeat(MAX_SEPARATOR_BYTES + 1)).is_err());
}

#[test]
fn defaults_exclude_look_alike_characters() {
    for _ in 0..20 {
        let password = generate_password(u8::MAX);
        assert!(!password.contains(|c| AMBIGUOUS.contains(c)));
    }
}
