//! Hidden terminal prompts, with an explicit standard-input channel for scripts.
//!
//! `pm --password-stdin …` reads every hidden value (master password, item
//! secret, custom field, TOTP secret) from standard input, one per line, in the
//! order the command would otherwise prompt for them.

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

/// Prompt twice for a new secret. `label` names it ("master password", "PIN").
pub fn try_prompt_for_confirmed_password(
    label: &str,
    require_minimum: bool,
    retry: impl Fn(&str),
) -> Result<String, PromptFailure> {
    let hidden =
        |prompt: &str, what: &str| hidden(prompt, what).map_err(PromptFailure::Unavailable);
    let first = if require_minimum {
        format!("New {label} (14+ characters, hard to guess): ")
    } else {
        format!("New {label}: ")
    };
    let second = format!("Re-enter the new {label}: ");
    let (first, second) = (first.as_str(), second.as_str());
    if from_stdin() {
        // Scripts supply the value once; validation failures cannot be retried.
        // Wrapped at once so a rejected value is wiped too.
        let mut value = Zeroizing::new(hidden(first, label)?);
        if require_minimum {
            pm_service::encryption::validate_new_password(&value)
                .map_err(|error| PromptFailure::Rejected(format!("{error}.")))?;
        }
        return Ok(std::mem::take(&mut *value));
    }
    loop {
        let mut p1 = Zeroizing::new(hidden(first, label)?);
        if require_minimum && let Err(error) = pm_service::encryption::validate_new_password(&p1) {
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
