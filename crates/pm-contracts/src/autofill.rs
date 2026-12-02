//! Login, verification-code, payment-card and identity rules shared by every autofill surface:
//! Android reads sign-in rules through `autofill_rules` and classifies typed
//! fields through `typed_fill.rs`. The browser extension reads the same tables
//! from the generated `shared_rules.js`.
//! Field roles use HTML `autocomplete` names.
use serde_json::{Value, json};

pub const CARD_ROLES: &[&str] = &[
    "cc-name",
    "cc-given-name",
    "cc-additional-name",
    "cc-family-name",
    "cc-number",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-csc",
    "cc-type",
];
/// Name and address fields establish identity context for email/phone fields.
pub const IDENTITY_CONTEXT_ROLES: &[&str] = &[
    "name",
    "given-name",
    "additional-name",
    "family-name",
    "honorific-prefix",
    "honorific-suffix",
    "organization",
    "street-address",
    "address-line1",
    "address-line2",
    "address-line3",
    "address-level1",
    "address-level2",
    "address-level3",
    "address-level4",
    "country",
    "country-name",
    "postal-code",
];
/// Identity fields that count only beside a name or address field, as they
/// are common on login and search forms.
pub const CONTACT_ROLES: &[&str] = &["nickname", "email", "tel"];
/// Explicit sign-in roles: such a field is never a card or identity field.
pub const LOGIN_TOKENS: &[&str] = &[
    "username",
    "current-password",
    "new-password",
    "one-time-code",
];

/// A role guessed from a field's normalized description (see [`normalize`]).
/// It matches when every fragment of any one alternative appears.
pub struct Guess {
    pub role: &'static str,
    pub any: &'static [&'static [&'static str]],
}
const fn guess(role: &'static str, any: &'static [&'static [&'static str]]) -> Guess {
    Guess { role, any }
}

/// Sign-in rules are flat lists so the small browser classifier and Android's
/// classifier can interpret exactly the same policy without regex dialects.
/// `*Words` match ASCII words; `*Hints` match normalized descriptions.
/// Card exclusions precede even explicit OTP hints. Bare "security code" is an
/// OTP hint; only explicit card wording makes it a card security code.
pub const LOGIN_PRIORITY: &[&str] = &[
    "card-code",
    "one-time-code",
    "new-password",
    "current-password",
    "search",
    "username",
];
pub const CARD_CODE_WORDS: &[&str] = &["cvv", "cvv2", "cvc", "cvc2", "csc"];
pub const CARD_CODE_HINTS: &[&str] = &["cardsecurity", "cardverification"];
pub const OTP_WORDS: &[&str] = &["otp", "totp", "2fa", "mfa"];
pub const OTP_HINTS: &[&str] = &[
    "onetime",
    "verificationcode",
    "verificationtoken",
    "verificationpin",
    "securitycode",
    "securitypin",
    "authenticatorcode",
    "authenticatorpin",
    "authenticationcode",
    "authenticationpin",
    "totppin",
    "totpcode",
    "smsotp",
    "otpcode",
    "otppin",
    "2facode",
    "2fapin",
    "mfacode",
    "mfapin",
];
pub const CONFIRMATION_HINTS: &[&str] = &["confirm", "repeat", "retype"];
pub const NEW_PASSWORD_HINTS: &[&str] = &["newpass", "createpass"];
pub const PASSWORD_HINTS: &[&str] = &["password"];
pub const SEARCH_HINTS: &[&str] = &["search", "query", "lookup", "find"];
pub const USERNAME_HINTS: &[&str] = &[
    "user", "login", "email", "account", "signin", "auth", "identif",
];

pub fn login_rules_json() -> Value {
    json!({
        "priority": LOGIN_PRIORITY,
        "cardTokens": CARD_ROLES,
        "cardCodeWords": CARD_CODE_WORDS,
        "cardCodeHints": CARD_CODE_HINTS,
        "otpWords": OTP_WORDS,
        "otpHints": OTP_HINTS,
        "newPasswordHints": CONFIRMATION_HINTS.iter().chain(NEW_PASSWORD_HINTS).collect::<Vec<_>>(),
        "confirmationHints": CONFIRMATION_HINTS,
        "passwordHints": PASSWORD_HINTS,
        "searchHints": SEARCH_HINTS,
        "usernameHints": USERNAME_HINTS,
    })
}

/// HTML sign-in role, with password input types supplied by the platform.
/// A masked numeric PIN is a password unless it has an explicit OTP hint.
pub fn login_role(description: &str, password_input: bool) -> Option<&'static str> {
    let lower = description.to_ascii_lowercase();
    let normalized = normalize(description);
    let hints = |list: &[&str]| list.iter().any(|hint| normalized.contains(hint));
    let words = |list: &[&str]| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| list.contains(&word))
    };
    let password = password_input || hints(PASSWORD_HINTS);
    for role in LOGIN_PRIORITY {
        let matches = match *role {
            "card-code" => {
                lower.split_whitespace().any(|t| CARD_ROLES.contains(&t))
                    || words(CARD_CODE_WORDS)
                    || hints(CARD_CODE_HINTS)
            }
            "one-time-code" => words(OTP_WORDS) || hints(OTP_HINTS),
            "new-password" => password && (hints(NEW_PASSWORD_HINTS) || hints(CONFIRMATION_HINTS)),
            "current-password" => password,
            "search" => hints(SEARCH_HINTS),
            "username" => hints(USERNAME_HINTS),
            _ => unreachable!("unknown login rule"),
        };
        if matches {
            return (!matches!(*role, "card-code" | "search")).then_some(*role);
        }
    }
    None
}

/// Card guesses in priority order; the first match wins.
pub const CARD_GUESSES: &[Guess] = &[
    guess(
        "cc-csc",
        &[
            &["cvc"],
            &["cvv"],
            &["cccsc"],
            &["cardsecurity"],
            &["cardverification"],
        ],
    ),
    guess(
        "cc-exp-month",
        &[&["expir", "month"], &["expmonth"], &["ccmonth"]],
    ),
    guess(
        "cc-exp-year",
        &[&["expir", "year"], &["expyear"], &["ccyear"]],
    ),
    guess("cc-exp", &[&["expir"], &["cardexp"], &["ccexp"]]),
    guess("cc-name", &[&["cardholder"], &["nameoncard"], &["ccname"]]),
    guess(
        "cc-number",
        &[&["cardnumber"], &["ccnumber"], &["creditcard"]],
    ),
];

/// Identity guesses in priority order; the first match wins. Unit numbers are
/// deliberately absent: "unit" also matches "United States".
pub const IDENTITY_GUESSES: &[Guess] = &[
    guess("postal-code", &[&["postal"], &["zip"]]),
    guess("address-line3", &[&["addressline3"], &["address3"]]),
    guess(
        "address-line2",
        &[&["addressline2"], &["address2"], &["apartment"], &["suite"]],
    ),
    guess(
        "address-line1",
        &[&["street"], &["addressline1"], &["address1"]],
    ),
    guess("address-level2", &[&["city"], &["town"]]),
    guess("address-level3", &[&["county"], &["district"]]),
    guess("address-level1", &[&["state"], &["province"], &["region"]]),
    guess("country-name", &[&["countryname"]]),
    guess("country", &[&["country"]]),
    guess("given-name", &[&["first", "name"], &["given", "name"]]),
    guess(
        "additional-name",
        &[&["middle", "name"], &["additional", "name"]],
    ),
    guess("family-name", &[&["last"], &["family"], &["surname"]]),
    guess("name", &[&["fullname"], &["contactname"]]),
    guess("organization", &[&["company"], &["organization"]]),
    guess("tel", &[&["phone"], &["mobile"], &["telephone"]]),
    guess("email", &[&["email"]]),
];

/// Lowercase ASCII letters and digits only, so `E-mail`, `e_mail` and `email`
/// compare equal.
pub fn normalize(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The first role in `guesses` whose fragments all appear in `normalized`.
pub fn infer(guesses: &[Guess], normalized: &str) -> Option<&'static str> {
    guesses
        .iter()
        .find(|guess| {
            guess
                .any
                .iter()
                .any(|fragments| fragments.iter().all(|f| normalized.contains(f)))
        })
        .map(|guess| guess.role)
}

/// Custom-field names (compared after [`normalize`]) that hold `role`'s value.
pub fn aliases(role: &str) -> &'static [&'static str] {
    match role {
        "cc-name" => &["cardholder", "cardholder name", "name on card", "cc name"],
        "cc-given-name" => &["cardholder first name", "cc given name"],
        "cc-additional-name" => &["cardholder middle name", "cc additional name"],
        "cc-family-name" => &["cardholder last name", "cc family name"],
        "cc-exp" => &[
            "expiration",
            "expiry",
            "expiration date",
            "expiry date",
            "cc exp",
        ],
        "cc-exp-month" => &[
            "expiration month",
            "expiry month",
            "exp month",
            "cc exp month",
        ],
        "cc-exp-year" => &["expiration year", "expiry year", "exp year", "cc exp year"],
        "cc-csc" => &["cvv", "cvc", "csc", "security code", "card security code"],
        "cc-type" => &["card type", "network", "brand"],
        "name" => &["name", "full name", "legal name"],
        "given-name" => &["first name", "given name"],
        "additional-name" => &["middle name", "additional name"],
        "family-name" => &["last name", "family name", "surname"],
        "honorific-prefix" => &["title", "prefix", "honorific prefix"],
        "honorific-suffix" => &["suffix", "honorific suffix"],
        "nickname" => &["nickname", "preferred name"],
        "email" => &["email", "email address"],
        "tel" => &["phone", "telephone", "mobile", "phone number"],
        "organization" => &["organization", "company", "business"],
        "street-address" => &["street address", "full address", "address"],
        "address-line1" => &["address line 1", "address1", "street"],
        "address-line2" => &["address line 2", "address2", "apartment", "suite", "unit"],
        "address-line3" => &["address line 3", "address3"],
        "address-level1" => &["state", "province", "region"],
        "address-level2" => &["city", "town"],
        "address-level3" => &["district", "county"],
        "address-level4" => &["suburb", "neighborhood"],
        "country" => &["country code", "country"],
        "country-name" => &["country name", "country"],
        "postal-code" => &["postal code", "zip", "zip code"],
        _ => &[],
    }
}

/// The field-classification tables as the extension reads them. Values are
/// computed by the vault, so aliases stay on the Rust side.
pub fn rules_json() -> Value {
    let guesses = |list: &[Guess]| {
        list.iter()
            .map(|guess| json!({ "role": guess.role, "any": guess.any }))
            .collect::<Vec<_>>()
    };
    json!({
        "cardRoles": CARD_ROLES,
        "identityContextRoles": IDENTITY_CONTEXT_ROLES,
        "contactRoles": CONTACT_ROLES,
        "loginTokens": LOGIN_TOKENS,
        "login": login_rules_json(),
        "cardGuesses": guesses(CARD_GUESSES),
        "identityGuesses": guesses(IDENTITY_GUESSES),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_rules_match_android_fixture() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../android/app/src/test/resources/login_field_rules.json"
        ))
        .unwrap();
        assert_eq!(login_rules_json(), fixture);
    }

    #[test]
    fn login_classification_uses_shared_priority() {
        for (description, password, expected) in [
            ("username", false, Some("username")),
            ("Login account identifier", false, Some("username")),
            ("Find account", false, None),
            ("current-password", false, Some("current-password")),
            ("PIN", true, Some("current-password")),
            ("new_password", true, Some("new-password")),
            ("Confirm", true, Some("new-password")),
            ("Confirm account", false, Some("username")),
            ("Repeat password", true, Some("new-password")),
            ("Re-type password", true, Some("new-password")),
            ("Create password", true, Some("new-password")),
            ("one-time-password", true, Some("one-time-code")),
            ("security code", false, Some("one-time-code")),
            ("mfa", false, Some("one-time-code")),
            ("2fa_pin", true, Some("one-time-code")),
            ("verification PIN", true, Some("one-time-code")),
            ("totpPin", true, Some("one-time-code")),
            ("card-input otp", false, Some("one-time-code")),
            ("one-time-code cc-csc OTP CVV", true, None),
            ("Card security code verification code", true, None),
            ("cvc2 mfa", false, None),
            ("coupon code", false, None),
            ("adoption", false, None),
            ("pin", false, None),
        ] {
            assert_eq!(login_role(description, password), expected, "{description}");
        }
        assert_eq!(infer(CARD_GUESSES, &normalize("Security code")), None);
    }

    #[test]
    fn guesses_follow_priority_and_ignore_punctuation() {
        let card = |text: &str| infer(CARD_GUESSES, &normalize(text));
        let identity = |text: &str| infer(IDENTITY_GUESSES, &normalize(text));
        assert_eq!(card("Expiration month"), Some("cc-exp-month"));
        assert_eq!(card("Month of expiry"), Some("cc-exp-month"));
        assert_eq!(card("Expiry"), Some("cc-exp"));
        assert_eq!(card("Security code (CVV)"), Some("cc-csc"));
        assert_eq!(identity("E-mail"), Some("email"));
        assert_eq!(identity("First name"), Some("given-name"));
        assert_eq!(identity("Country code"), Some("country"));
        assert_eq!(identity("Apartment or unit"), Some("address-line2"));
        assert_eq!(identity("Search"), None);
    }

    #[test]
    fn every_role_with_aliases_is_a_known_role() {
        for role in CARD_ROLES
            .iter()
            .chain(IDENTITY_CONTEXT_ROLES)
            .chain(CONTACT_ROLES)
        {
            assert!(!aliases(role).is_empty() || *role == "cc-number", "{role}");
        }
        for guess in CARD_GUESSES.iter().chain(IDENTITY_GUESSES) {
            assert!(
                CARD_ROLES
                    .iter()
                    .chain(IDENTITY_CONTEXT_ROLES)
                    .chain(CONTACT_ROLES)
                    .any(|role| *role == guess.role),
                "{}",
                guess.role
            );
        }
    }
}
