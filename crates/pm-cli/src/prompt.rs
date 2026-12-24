//! Hidden terminal prompts, with an explicit standard-input channel for scripts.
//!
//! `pm --password-stdin …` reads every hidden value (master password, item
//! secret, custom field, TOTP secret) from standard input, one per line, in the
//! order the command would otherwise prompt for them. An item secret that starts
//! with a `-----BEGIN …-----` line (an SSH private key) continues through its
//! matching `-----END …-----` line.

use std::io::{self, BufRead};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

static FROM_STDIN: AtomicBool = AtomicBool::new(false);

/// Read hidden values from standard input instead of the terminal.
pub fn use_stdin(enabled: bool) {
    FROM_STDIN.store(enabled, Ordering::Relaxed);
}

/// Whether hidden values come from standard input (`--password-stdin`).
pub fn from_stdin() -> bool {
    FROM_STDIN.load(Ordering::Relaxed)
}

pub const NO_TERMINAL: &str = "No terminal is available for a hidden prompt. Pipe the value \
                               with `pm --password-stdin …`, or use a key file with --key.";

/// Prompt for one hidden value. `what` names it in error messages.
pub fn hidden(prompt: &str, what: &str) -> Result<String, String> {
    if from_stdin() {
        let mut line = Zeroizing::new(String::new());
        let read = io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|error| format!("could not read {what} from standard input: {error}"))?;
        if read == 0 {
            return Err(format!(
                "standard input ended before the {what} was supplied (--password-stdin reads \
                 one value per line)"
            ));
        }
        let length = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(length);
        // Move the buffer out rather than copying it, so no unwiped copy is left behind.
        return Ok(std::mem::take(&mut *line));
    }
    rpassword::prompt_password(prompt).map_err(|error| describe(&error, what))
}

/// Largest item secret read as a block or from a file; keys are far smaller.
const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Prompt for one item secret: a hidden line, or a whole pasted key block.
/// Without this, only the first line of an SSH private key would be saved.
pub fn hidden_secret(prompt: &str, what: &str) -> Result<String, String> {
    let first = hidden(prompt, what)?;
    if key_block_end(&first).is_some() && !from_stdin() {
        eprintln!("Reading a multi-line key; it ends at its -----END line.");
    }
    complete_key_block(first, what, || hidden("", what))
}

/// The line that ends the key block `line` starts, if it starts one.
fn key_block_end(line: &str) -> Option<String> {
    let label = line
        .trim()
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?;
    // A whole block on one line has its END here already.
    (!label.contains("-----")).then(|| format!("-----END {label}-----"))
}

/// `first`, with the rest of the key block it starts read from `next`.
fn complete_key_block(
    first: String,
    what: &str,
    mut next: impl FnMut() -> Result<String, String>,
) -> Result<String, String> {
    let Some(end) = key_block_end(&first) else {
        return Ok(first);
    };
    let first = Zeroizing::new(first);
    // Sized up front: growing would leave unwiped copies behind.
    let mut block = Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES));
    block.push_str(first.trim());
    loop {
        let line = Zeroizing::new(next().map_err(|_| {
            format!("the {what} is incomplete: its {end:?} line is missing. Nothing was saved")
        })?);
        if block.len() + line.len() >= MAX_SECRET_BYTES {
            return Err(format!(
                "the {what} is longer than 64 KiB. Nothing was saved"
            ));
        }
        block.push('\n');
        block.push_str(line.trim_end_matches('\r'));
        if line.trim() == end {
            return Ok(std::mem::take(&mut *block));
        }
    }
}

/// An item secret from a file (`--secret-file`), without its final line break.
pub fn secret_from_file(path: &str) -> Result<String, String> {
    let bytes =
        pm_service::file::read_bounded_file(std::path::Path::new(path), MAX_SECRET_BYTES as u64)
            .map_err(|error| format!("could not read the secret from {path}: {error}"))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("{path} is not a text file, so it cannot be an item's secret"))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.is_empty() {
        return Err(format!("{path} is empty"));
    }
    if let Some(end) = text.lines().next().and_then(key_block_end)
        && !text.lines().any(|line| line.trim() == end)
    {
        return Err(format!(
            "the key in {path} is incomplete: its {end:?} line is missing. Nothing was saved"
        ));
    }
    Ok(text.to_owned())
}

/// Prompt for a new item secret: twice when it is typed, once for a pasted key
/// block or a scripted value.
pub fn confirmed_secret(label: &str, retry: impl Fn(&str)) -> Result<String, String> {
    loop {
        let mut first = Zeroizing::new(hidden_secret(&format!("New {label}: "), label)?);
        if from_stdin() || first.contains('\n') {
            return Ok(std::mem::take(&mut *first));
        }
        let second = Zeroizing::new(hidden(
            &format!("Re-enter the new {label}: "),
            &format!("{label} confirmation"),
        )?);
        if first == second {
            return Ok(std::mem::take(&mut *first));
        }
        retry("The two entries don't match. Try again.");
    }
}

fn describe(error: &io::Error, what: &str) -> String {
    // ENXIO (6) is what Unix reports when /dev/tty has no controlling terminal.
    if error.raw_os_error() == Some(6)
        || matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::Unsupported
        )
    {
        NO_TERMINAL.to_owned()
    } else {
        format!("could not read {what}: {error}")
    }
}

/// Why a prompt for a new secret produced no value.
#[derive(Debug, PartialEq, Eq)]
pub enum PromptFailure {
    /// The password policy rejected a scripted value (invalid input).
    Rejected(String),
    /// The prompt could not run or read its input.
    Unavailable(String),
}

impl std::fmt::Display for PromptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(message) | Self::Unavailable(message) => f.write_str(message),
        }
    }
}

/// Prompt twice for a new password that must be hard to guess. `label` names
/// it ("master password", "backup password").
pub fn try_prompt_for_confirmed_password(
    label: &str,
    retry: impl Fn(&str),
) -> Result<String, PromptFailure> {
    let hidden =
        |prompt: &str, what: &str| hidden(prompt, what).map_err(PromptFailure::Unavailable);
    let first = format!("New {label} (14+ characters, hard to guess): ");
    let second = format!("Re-enter the new {label}: ");
    let (first, second) = (first.as_str(), second.as_str());
    if from_stdin() {
        // Scripts supply the value once; validation failures cannot be retried.
        // Wrapped at once so a rejected value is wiped too.
        let mut value = Zeroizing::new(hidden(first, label)?);
        pm_service::encryption::validate_new_password(&value)
            .map_err(|error| PromptFailure::Rejected(format!("{error}.")))?;
        return Ok(std::mem::take(&mut *value));
    }
    loop {
        let mut p1 = Zeroizing::new(hidden(first, label)?);
        if let Err(error) = pm_service::encryption::validate_new_password(&p1) {
            // Explain the rule immediately instead of after a second prompt.
            retry(&format!("{error}. Try again."));
            p1.zeroize();
            continue;
        }
        let mut p2 = Zeroizing::new(hidden(second, &format!("{label} confirmation"))?);
        if p1 == p2 {
            p2.zeroize();
            return Ok(std::mem::take(&mut *p1));
        }
        retry("The two entries don't match. Try again.");
        p1.zeroize();
        p2.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret read from `lines`, and how many of them it used.
    fn read(lines: &[&str]) -> (Result<String, String>, usize) {
        let mut rest = lines[1..].iter();
        let value = complete_key_block(lines[0].to_owned(), "SSH private key", || {
            rest.next()
                .map(|line| (*line).to_owned())
                .ok_or_else(|| "standard input ended".to_owned())
        });
        (value, lines.len() - rest.len())
    }

    #[test]
    fn a_key_block_is_read_whole_and_other_secrets_stay_one_line() {
        let begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        let end = "-----END OPENSSH PRIVATE KEY-----";
        let (value, used) = read(&[begin, "synthetic", "", "body\r", end, "next value"]);
        assert_eq!(value.unwrap(), format!("{begin}\nsynthetic\n\nbody\n{end}"));
        assert_eq!(used, 5, "the next value is left for the next prompt");
        for single in [
            "hunter2",
            "",
            "-----BEGIN something else",
            "-----BEGIN KEY----- body -----END KEY-----",
        ] {
            let (value, used) = read(&[single, "next value"]);
            assert_eq!((value.unwrap().as_str(), used), (single, 1));
        }
        // A cut-off key is an error, never a saved first line.
        for cut in [&[begin][..], &[begin, "body", "-----END OTHER KEY-----"]] {
            let error = read(cut).0.unwrap_err();
            assert!(error.contains("incomplete"), "{error}");
        }
        let long = "x".repeat(MAX_SECRET_BYTES);
        assert!(read(&[begin, &long, end]).0.is_err());
    }

    #[test]
    fn a_secret_file_loses_only_its_final_line_break() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_str().unwrap();
        for (contents, expected) in [
            (&b"line one\nline two\n"[..], Some("line one\nline two")),
            (b"no line break", Some("no line break")),
            (b"windows\r\n", Some("windows")),
            (b"spaced  \n\n", Some("spaced  \n")),
            (b"", None),
            (b"\n", None),
            (b"\xff\xfe", None),
            (
                b"-----BEGIN A KEY-----\r\nx\r\n-----END A KEY-----\r\n",
                Some("-----BEGIN A KEY-----\r\nx\r\n-----END A KEY-----"),
            ),
            // A cut-off key, and a complete one with a certificate after it.
            (b"-----BEGIN A KEY-----\nx\n", None),
            (
                b"-----BEGIN A-----\nx\n-----END A-----\n-----BEGIN B-----",
                Some("-----BEGIN A-----\nx\n-----END A-----\n-----BEGIN B-----"),
            ),
        ] {
            std::fs::write(path, contents).unwrap();
            assert_eq!(secret_from_file(path).ok().as_deref(), expected);
        }
        std::fs::write(path, vec![b'x'; MAX_SECRET_BYTES + 1]).unwrap();
        assert!(secret_from_file(path).is_err());
    }

    #[test]
    fn missing_terminal_errors_name_the_scripted_alternative() {
        let error = std::io::Error::from_raw_os_error(6);
        assert_eq!(super::describe(&error, "password"), super::NO_TERMINAL);
        let other = std::io::Error::other("boom");
        assert_eq!(
            super::describe(&other, "password"),
            "could not read password: boom"
        );
    }
}
