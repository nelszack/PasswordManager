use std::fmt;

/// Domain failures carry a stable category independently of their display text.
#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    /// Decryption failed: a wrong password or key, or modified contents.
    WrongKey,
    NotFound(String),
    InvalidInput(String),
    Conflict(String),
    Persistence(String),
    /// The replacement is visible, but directory sync failed. Do not roll back.
    Durability(String),
    Validation(String),
    /// Key derivation was refused because the process-wide budget is
    /// saturated: no credential was checked, so it is not a failed attempt.
    /// Retryable, reported as a conflict.
    Busy,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("vault is locked"),
            Self::WrongKey => f.write_str("incorrect password/key or modified encrypted contents"),
            Self::Busy => f.write_str(crate::kdf::BUSY),
            Self::NotFound(message)
            | Self::InvalidInput(message)
            | Self::Conflict(message)
            | Self::Persistence(message)
            | Self::Durability(message)
            | Self::Validation(message) => f.write_str(message),
        }
    }
}
impl std::error::Error for VaultError {}
impl From<String> for VaultError {
    fn from(message: String) -> Self {
        Self::Validation(message)
    }
}
impl From<&str> for VaultError {
    fn from(message: &str) -> Self {
        Self::Validation(message.into())
    }
}

impl VaultError {
    pub fn committed(&self) -> bool {
        matches!(self, Self::Durability(_))
    }

    pub(super) fn context(self, context: impl fmt::Display) -> Self {
        let message = format!("{context}: {self}");
        match self {
            Self::Locked => Self::Locked,
            Self::Busy => Self::Busy,
            Self::NotFound(_) => Self::NotFound(message),
            Self::InvalidInput(_) => Self::InvalidInput(message),
            Self::Conflict(_) => Self::Conflict(message),
            Self::Persistence(_) => Self::Persistence(message),
            Self::Durability(_) => Self::Durability(message),
            Self::Validation(_) | Self::WrongKey => Self::Validation(message),
        }
    }
}
