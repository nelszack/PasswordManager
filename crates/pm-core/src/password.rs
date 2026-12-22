use crate::clipboard::copy_with_timeout;
use rand::prelude::*;
use zxcvbn::{Score, zxcvbn};

// One generator policy for every surface, defined beside the other shared
// contracts so the browser extension and Android read the same values.
pub use pm_contracts::generator::*;

pub struct PasswordOptions<'a> {
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: Option<&'a str>,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions<'_> {
    fn default() -> Self {
        Self {
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: Some(DEFAULT_SYMBOLS),
            exclude_ambiguous: EXCLUDE_AMBIGUOUS,
        }
    }
}

pub fn generate_password(len: u8) -> String {
    generate_password_with_options(len, &PasswordOptions::default())
        .expect("password length must be nonzero and the default character set must be valid")
}

pub fn generate_password_with_options(
    len: u8,
    options: &PasswordOptions<'_>,
) -> Result<String, String> {
    if !LENGTH_RANGE.contains(&len) {
        return Err(length_error());
    }
    generate_password_with_rng(len, options, &mut rand::rng())
}

fn generate_password_with_rng<R: Rng + ?Sized>(
    len: u8,
    options: &PasswordOptions<'_>,
    rng: &mut R,
) -> Result<String, String> {
    if len == 0 {
        return Err(length_error());
    }
    if let Some(symbols) = options.symbols {
        if !symbols.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err("Symbols must be printable ASCII characters.".to_string());
        }
        if symbols.len() > MAX_SYMBOL_BYTES {
            return Err(format!("Use at most {MAX_SYMBOL_BYTES} symbols."));
        }
    }
    let mut classes = Vec::new();
    for (enabled, characters) in [
        (options.uppercase, UPPERCASE),
        (options.lowercase, LOWERCASE),
        (options.digits, DIGITS),
        (options.symbols.is_some(), options.symbols.unwrap_or("")),
    ] {
        if enabled {
            let class: Vec<u8> = characters
                .bytes()
                .filter(|byte| !options.exclude_ambiguous || !AMBIGUOUS.as_bytes().contains(byte))
                .collect();
            if !class.is_empty() {
                classes.push(class);
            }
        }
    }
    if classes.is_empty() {
        return Err("at least one non-empty character class is required".to_string());
    }
    let charset: Vec<u8> = classes.iter().flatten().copied().collect();
    let mut password = Vec::with_capacity(len as usize);

    if len as usize >= classes.len() {
        for class in &classes {
            password.push(class[rng.random_range(0..class.len())]);
        }
    }

    while password.len() < len as usize {
        password.push(charset[rng.random_range(0..charset.len())]);
    }
    password.shuffle(rng);
    String::from_utf8(password)
        .map_err(|_| "symbols must contain ASCII characters only".to_string())
}

pub fn generate_passphrase(words: u8, separator: &str) -> Result<String, String> {
    if !WORDS_RANGE.contains(&words) {
        return Err(words_error());
    }
    if separator.chars().any(char::is_control) {
        return Err("The separator cannot contain control characters.".to_string());
    }
    if separator.len() > MAX_SEPARATOR_BYTES {
        return Err(format!(
            "Use a separator of at most {MAX_SEPARATOR_BYTES} bytes."
        ));
    }
    let mut rng = rand::rng();
    Ok((0..words)
        .map(|_| {
            format!(
                "{}{}",
                PASSPHRASE_ADJECTIVES[rng.random_range(0..PASSPHRASE_ADJECTIVES.len())],
                PASSPHRASE_NOUNS[rng.random_range(0..PASSPHRASE_NOUNS.len())]
            )
        })
        .collect::<Vec<_>>()
        .join(separator))
}

/// The display text for a generated password, with an optional stats report,
/// plus a warning when copying was requested and failed.
pub fn generated_password_output(
    pass: &str,
    report: Option<&str>,
    copy: bool,
    copy_time: u8,
) -> (zeroize::Zeroizing<String>, Option<String>) {
    let mut output = zeroize::Zeroizing::new(String::with_capacity(
        pass.len() + 11 + report.map_or(0, str::len),
    ));
    output.push_str("Password: ");
    output.push_str(pass);
    output.push('\n');
    if let Some(report) = report {
        output.push_str(report);
    }
    let warning = if copy {
        copy_with_timeout(pass, copy_time)
            .err()
            .map(|error| format!("Not copied: {}.", crate::clipboard::describe_error(&error)))
    } else {
        None
    };
    (output, warning)
}

/// zxcvbn score (0–4) and its plain-language rating, for strength meters.
pub fn strength_rating(pass: &str) -> (u8, &'static str) {
    rating(zxcvbn(pass, &[]).score())
}

/// One zxcvbn estimate as both the meter rating and the stats report.
pub struct Assessment {
    pub score: u8,
    pub rating: &'static str,
    pub report: String,
}

/// Score a password once for callers that need the rating and the report.
pub fn assess(pass: &str) -> Assessment {
    let estimate = zxcvbn(pass, &[]);
    let (score, rating) = rating(estimate.score());
    Assessment {
        score,
        rating,
        report: strength_report(&estimate),
    }
}

/// The display rating for an already computed score.
pub fn rating(score: Score) -> (u8, &'static str) {
    match score {
        Score::Zero => (0, "Very weak"),
        Score::One => (1, "Weak"),
        Score::Two => (2, "Fair"),
        Score::Three => (3, "Good"),
        _ => (4, "Strong"),
    }
}

/// Build zxcvbn's dictionaries (about 15 ms, once per process) on a
/// background thread, so the first password a request scores (a single add
/// or edit is scored as it is saved) does not wait for them.
pub fn warm_estimator() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("zxcvbn-warmup".into())
            .spawn(|| drop(zxcvbn("warm-up synthetic 2026", &[])));
    });
}

/// [`rating`] for a score received as a number, if it is one.
pub fn score_rating(score: u8) -> Option<(u8, &'static str)> {
    Score::try_from(score).ok().map(rating)
}

pub fn password_strength_output(pass: &str) -> String {
    strength_report(&zxcvbn(pass, &[]))
}

fn strength_report(estimate: &zxcvbn::Entropy) -> String {
    let mut output = String::from("Password stats:\n");
    let entropy = (estimate.guesses() as f64).log2();
    output.push_str(&format!("    Score (0-4): {}\n", estimate.score()));
    output.push_str(&format!("    Entropy: {entropy:.2} bits\n"));
    let rating = match estimate.score() {
        Score::Zero => "Very Weak",
        Score::One => "Weak",
        Score::Two => "Fair",
        Score::Three => "Good",
        Score::Four => "Strong",
        _ => unreachable!(),
    };
    output.push_str(&format!("    Strength: {rating}\n"));
    if let Some(feedback) = estimate.feedback() {
        if let Some(warning) = feedback.warning() {
            output.push_str(&format!("    Warning: {warning}\n"));
        }
        let mut parts = Vec::new();
        for suggestion in feedback.suggestions() {
            parts.push(suggestion.to_string());
        }
        if !parts.is_empty() {
            output.push_str(&format!("    Suggestions: {}\n", parts.join(". ")));
        }
    }
    output
}

#[cfg(test)]
#[path = "password_tests.rs"]
mod test;
