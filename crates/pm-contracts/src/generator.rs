//! The password generator policy every client shares: the CLI, desktop app
//! and Android generate through `password_manager::password`, and the browser
//! extension, which generates inside the page, receives these values through
//! the generated command contract ([`policy_json`]).
use serde_json::{Value, json};
use std::ops::RangeInclusive;

/// Password lengths every surface accepts.
pub const LENGTH_RANGE: RangeInclusive<u8> = 8..=255;
/// Passphrase word counts every surface accepts.
pub const WORDS_RANGE: RangeInclusive<u8> = 3..=64;
pub const DEFAULT_LENGTH: u8 = 20;
pub const DEFAULT_WORDS: u8 = 6;
pub const DEFAULT_SEPARATOR: &str = "-";
pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*-_=+";
/// Look-alike characters, excluded by default.
pub const AMBIGUOUS: &str = "Il1O0o|`'\"";
pub const MAX_SEPARATOR_BYTES: usize = 32;
pub const MAX_SYMBOL_BYTES: usize = 128;
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const DIGITS: &str = "0123456789";
/// Passphrase words are one adjective and one noun joined, such as `amberfox`.
pub const PASSPHRASE_ADJECTIVES: &[&str] = &[
    "amber", "ancient", "autumn", "bold", "bright", "calm", "cedar", "cinder", "clear", "cloud",
    "cobalt", "coral", "crisp", "dawn", "deep", "ember", "fable", "fair", "fern", "frost",
    "gentle", "gold", "grand", "green", "harbor", "hidden", "indigo", "iron", "ivory", "jade",
    "keen", "lively", "lunar", "maple", "merry", "misty", "noble", "north", "ocean", "olive",
    "opal", "quiet", "rapid", "red", "river", "royal", "sage", "silver", "solar", "solid",
    "spring", "stone", "swift", "tender", "tidal", "true", "velvet", "vivid", "warm", "wild",
    "winter", "wise", "young", "zenith",
];
pub const PASSPHRASE_NOUNS: &[&str] = &[
    "acorn", "badger", "beacon", "birch", "brook", "canyon", "castle", "comet", "crane", "creek",
    "dolphin", "eagle", "falcon", "field", "finch", "forest", "fox", "garden", "glade", "grove",
    "heron", "hill", "island", "lake", "lantern", "lark", "leaf", "meadow", "moon", "oak", "otter",
    "owl", "panda", "peak", "pine", "planet", "quartz", "raven", "reef", "ridge", "robin", "sail",
    "shore", "sparrow", "star", "summit", "sun", "tiger", "trail", "tree", "valley", "violet",
    "wave", "willow", "wind", "wolf", "wren", "yard", "zephyr", "harvest", "isle", "orchard",
    "prairie", "rain",
];

/// The shared range errors, phrased for every surface.
pub fn length_error() -> String {
    format!(
        "Choose a length between {} and {}.",
        LENGTH_RANGE.start(),
        LENGTH_RANGE.end()
    )
}
pub fn words_error() -> String {
    format!(
        "Choose between {} and {} words.",
        WORDS_RANGE.start(),
        WORDS_RANGE.end()
    )
}

/// Whether look-alike characters are excluded unless a person opts in.
pub const EXCLUDE_AMBIGUOUS: bool = true;

/// The policy as the extension and Android read it.
pub fn policy_json() -> Value {
    json!({
        "length": { "min": LENGTH_RANGE.start(), "max": LENGTH_RANGE.end(), "default": DEFAULT_LENGTH },
        "words": { "min": WORDS_RANGE.start(), "max": WORDS_RANGE.end(), "default": DEFAULT_WORDS },
        "separator": { "default": DEFAULT_SEPARATOR, "maxBytes": MAX_SEPARATOR_BYTES },
        "symbols": { "default": DEFAULT_SYMBOLS, "maxBytes": MAX_SYMBOL_BYTES },
        "excludeAmbiguous": EXCLUDE_AMBIGUOUS,
        "ambiguous": AMBIGUOUS,
        "uppercase": UPPERCASE,
        "lowercase": LOWERCASE,
        "digits": DIGITS,
        "adjectives": PASSPHRASE_ADJECTIVES,
        "nouns": PASSPHRASE_NOUNS,
    })
}
