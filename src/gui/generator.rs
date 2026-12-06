use super::*;

pub(super) struct State {
    pub(super) length: String,
    pub(super) passphrase: bool,
    pub(super) words: String,
    pub(super) value: GeneratedSecret,
    pub(super) stats: String,
    pub(super) options: Options,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Default,
    Enabled,
    Disabled,
}

impl Policy {
    pub const ALL: [Self; 3] = [Self::Default, Self::Enabled, Self::Disabled];

    pub fn resolve(self, configured: bool) -> bool {
        match self {
            Self::Default => configured,
            Self::Enabled => true,
            Self::Disabled => false,
        }
    }
}

impl std::fmt::Display for Policy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Default => "Use persistent setting",
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationPolicy {
    pub stats: bool,
    pub copy: bool,
    pub copy_timeout: u8,
}

#[derive(Clone, Copy, Debug)]
pub enum Toggle {
    Uppercase,
    Lowercase,
    Digits,
    Symbols,
    Ambiguous,
}
#[derive(Clone, Debug)]
pub enum Event {
    Toggle(Toggle, bool),
    Symbols(String),
    Separator(String),
    Stats(Policy),
    Copy(Policy),
    CopyTimeout(String),
    Check(SecretString),
    Evaluate,
}
pub struct Options {
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub symbol_set: String,
    pub ambiguous: bool,
    pub separator: String,
    pub stats: Policy,
    pub copy: Policy,
    /// An empty value follows the persistent clipboard timeout.
    pub copy_timeout: String,
    pub check: SecretString,
    pub assessment: String,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            symbol_set: password_manager::password::DEFAULT_SYMBOLS.into(),
            ambiguous: password_manager::password::EXCLUDE_AMBIGUOUS,
            separator: password_manager::password::DEFAULT_SEPARATOR.into(),
            stats: Policy::Default,
            copy: Policy::Default,
            copy_timeout: String::new(),
            check: SecretString::default(),
            assessment: String::new(),
        }
    }
}
impl Options {
    pub fn input_error(&self, passphrase: bool, length: &str, words: &str) -> Option<String> {
        use password_manager::password::{LENGTH_RANGE, WORDS_RANGE, length_error, words_error};
        // The same ranges on every surface (desktop, CLI, Android, extension).
        if passphrase {
            if words
                .trim()
                .parse::<u8>()
                .ok()
                .is_none_or(|value| !WORDS_RANGE.contains(&value))
            {
                return Some(words_error());
            }
        } else {
            if length
                .trim()
                .parse::<u8>()
                .ok()
                .is_none_or(|value| !LENGTH_RANGE.contains(&value))
            {
                return Some(length_error());
            }
            if !self.uppercase && !self.lowercase && !self.digits && !self.symbols {
                return Some("Select at least one character group.".into());
            }
            if self.symbols && self.symbol_set.is_empty() {
                return Some("Enter allowed symbols or turn off Symbols.".into());
            }
        }
        None
    }
    pub fn stats_enabled(&self, conf: &Config) -> bool {
        self.stats.resolve(conf.genpass.stats)
    }

    pub fn copy_timeout(&self, conf: &Config) -> Result<u8, String> {
        let value = self.copy_timeout.trim();
        if value.is_empty() {
            Ok(conf.clipboard.timeout)
        } else {
            value
                .parse::<u8>()
                .map_err(|_| "Choose a clipboard timeout between 0 and 255 seconds.".into())
        }
    }

    /// Resolve each generation against current persistent defaults. Validate
    /// even when automatic copying is disabled, as the CLI does for copy-time.
    pub fn generation_policy(&self, conf: &Config) -> Result<GenerationPolicy, String> {
        let copy_timeout = self.copy_timeout(conf)?;
        Ok(GenerationPolicy {
            stats: self.stats_enabled(conf),
            copy: self.copy.resolve(conf.genpass.copy) && copy_timeout > 0,
            copy_timeout,
        })
    }

    pub fn generate(&self, passphrase: bool, length: &str, words: &str) -> Result<String, String> {
        if passphrase {
            let words = words
                .trim()
                .parse::<u8>()
                .map_err(|_| password_manager::password::words_error())?;
            password_manager::password::generate_passphrase(words, &self.separator)
        } else {
            let length = length
                .trim()
                .parse::<u8>()
                .map_err(|_| password_manager::password::length_error())?;
            password_manager::password::generate_password_with_options(
                length,
                &password_manager::password::PasswordOptions {
                    uppercase: self.uppercase,
                    lowercase: self.lowercase,
                    digits: self.digits,
                    symbols: self.symbols.then_some(self.symbol_set.as_str()),
                    exclude_ambiguous: self.ambiguous,
                },
            )
        }
    }
    pub fn update(&mut self, event: Event) {
        match event {
            Event::Toggle(toggle, value) => {
                *match toggle {
                    Toggle::Uppercase => &mut self.uppercase,
                    Toggle::Lowercase => &mut self.lowercase,
                    Toggle::Digits => &mut self.digits,
                    Toggle::Symbols => &mut self.symbols,
                    Toggle::Ambiguous => &mut self.ambiguous,
                } = value
            }
            Event::Symbols(value) => self.symbol_set = value,
            Event::Separator(value) => self.separator = value,
            Event::Stats(value) => self.stats = value,
            Event::Copy(value) => self.copy = value,
            Event::CopyTimeout(value) => self.copy_timeout = value,
            Event::Check(value) => {
                self.check = value;
                self.assessment.clear();
            }
            Event::Evaluate => {
                self.assessment =
                    password_manager::password::password_strength_output(self.check.expose());
                self.check.zeroize();
            }
        }
    }
}

impl App {
    pub(super) fn update_generator(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Generator(event) => {
                let changes_output = matches!(
                    event,
                    Event::Toggle(..) | Event::Symbols(_) | Event::Separator(_)
                );
                self.generation.options.update(event);
                if changes_output {
                    self.refresh_preview();
                }
            }
            Message::GeneratorLength(value) => {
                self.generation.length = value;
                self.refresh_preview();
            }
            Message::Passphrase(value) => {
                self.generation.passphrase = value;
                self.refresh_preview();
            }
            Message::Words(value) => {
                self.generation.words = value;
                self.refresh_preview();
            }
            Message::Generate => {
                return self.reload_then(Then::Generate);
            }
            Message::ShowGenerated(value) => self.generation.value.set_visible(value),
            Message::UseGenerated
                if self.connection.session.is_some() && !self.generation.value.is_empty() =>
            {
                self.ui.transfer_generated = true;
            }
            Message::CancelGenerated => self.ui.transfer_generated = false,
            Message::ConfirmGenerated
                if self.ui.transfer_generated
                    && self.connection.session.is_some()
                    && !self.generation.value.is_empty() =>
            {
                self.ui.transfer_generated = false;
                let draft = self.vault.editor.get_or_insert_with(Draft::default);
                draft.set_password(self.generation.value.secret());
                draft.replace_password = true;
                draft.dirty = true;
                draft.secret_editor = text_editor::Content::new();
                draft.multiline = false;
                self.tab = Tab::Vault;
                self.hide_secrets();
                self.notice =
                    "Generated secret added to the draft. Save the item to keep it.".into();
                return iced::widget::operation::focus("item-name");
            }
            Message::CopyGenerated if !self.generation.value.is_empty() => {
                return self.reload_then(Then::CopyGenerated);
            }
            _ => {}
        }
        Task::none()
    }
}

impl App {
    /// Show or hide the current value's stats after the settings change.
    pub(super) fn refresh_generator_stats(&mut self, conf: &Config) {
        self.show_generator_stats(self.generation.options.stats_enabled(conf));
    }

    /// Show the current value's stats report, scored when the value was made.
    fn show_generator_stats(&mut self, enabled: bool) {
        self.generation.stats = if enabled {
            self.generation.value.report().to_owned()
        } else {
            String::new()
        };
    }

    /// Show a fresh value without copying it: when the Generator opens empty, or
    /// when an option changes so the displayed value always matches the options.
    pub(super) fn preview_generated(&mut self) {
        let Ok(policy) = self.generation.options.generation_policy(&self.conf) else {
            return;
        };
        let Ok(value) = self.generation.options.generate(
            self.generation.passphrase,
            &self.generation.length,
            &self.generation.words,
        ) else {
            return;
        };
        self.ui.transfer_generated = false;
        self.generation.value = value.into();
        self.generation.value.set_visible(false);
        self.show_generator_stats(policy.stats);
    }

    fn refresh_preview(&mut self) {
        if self.tab == Tab::Generator && !self.generation.value.is_empty() {
            self.preview_generated();
        }
    }

    pub(super) fn generate(&mut self) -> Task<Message> {
        let policy = match self.generation.options.generation_policy(&self.conf) {
            Ok(policy) => policy,
            Err(error) => {
                self.report_error(error);
                return Task::none();
            }
        };
        let generated = self.generation.options.generate(
            self.generation.passphrase,
            &self.generation.length,
            &self.generation.words,
        );
        match generated {
            Ok(value) => {
                if self.tab == Tab::Vault
                    && let Some(draft) = self.vault.editor.as_mut()
                {
                    draft.set_password(value.into());
                    draft.secret_editor = if draft.multiline {
                        text_editor::Content::with_text(draft.password.expose())
                    } else {
                        text_editor::Content::new()
                    };
                    draft.replace_password = true;
                    draft.dirty = true;
                    self.notice =
                        "Generated a replacement password. Save the item to keep it.".into();
                } else {
                    self.ui.transfer_generated = false;
                    self.generation.value = value.into();
                    self.show_generator_stats(policy.stats);
                    self.generation.value.set_visible(false);
                    self.notice = Notice::tagged(
                        NoticeKind::GeneratedReady,
                        "New secret ready. Copy it or save it in an item; it clears from this \
                         screen after 60 seconds.",
                    );
                    let show = iced::widget::operation::snap_to(
                        "generator-form",
                        iced::widget::operation::RelativeOffset::START,
                    );
                    if policy.copy {
                        return Task::batch([show, self.copy_generated()]);
                    }
                    return show;
                }
            }
            Err(error) => self.report_error(error),
        }
        Task::none()
    }

    pub(super) fn copy_generated(&mut self) -> Task<Message> {
        let value = self.generation.value.secret();
        let timeout = match self.generation.options.copy_timeout(&self.conf) {
            Ok(timeout) => timeout,
            Err(error) => {
                self.report_error(error);
                return Task::none();
            }
        };
        if value.is_empty() {
            return Task::none();
        }
        if timeout == 0 {
            self.notice = "Copying is disabled because the clipboard timeout is zero.".into();
            return Task::none();
        }
        self.launch(Job::CopyGenerated, move || {
            password_manager::clipboard::copy_with_timeout(value.expose(), timeout)?;
            Ok(Reply::Copied)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generator_honors_character_classes_and_passphrase_separator() {
        let options = Options {
            uppercase: false,
            lowercase: false,
            symbols: false,
            ambiguous: false,
            ..Default::default()
        };
        assert!(
            options
                .generate(false, "50", "6")
                .unwrap()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        );
        let options = Options {
            separator: ".".into(),
            ..Default::default()
        };
        assert_eq!(
            options
                .generate(true, "20", "7")
                .unwrap()
                .split('.')
                .count(),
            7
        );
        let options = Options {
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(options.generate(false, "20", "6").is_err());
    }
    #[test]
    fn password_strength_check_clears_its_input_and_does_not_echo_it() {
        let mut options = Options::default();
        options.update(Event::Check("my private password 123".into()));
        options.update(Event::Evaluate);
        assert!(options.check.is_empty());
        assert!(!options.assessment.is_empty());
        assert!(!options.assessment.contains("my private password 123"));
    }

    #[test]
    fn generation_overrides_follow_current_defaults_until_explicitly_changed() {
        let mut options = Options::default();
        let mut conf = Config::default();
        for enabled in [true, false] {
            conf.genpass.stats = enabled;
            conf.genpass.copy = enabled;
            conf.clipboard.timeout = if enabled { 255 } else { 1 };
            assert_eq!(
                options.generation_policy(&conf).unwrap(),
                GenerationPolicy {
                    stats: enabled,
                    copy: enabled,
                    copy_timeout: conf.clipboard.timeout,
                }
            );
        }
        options.update(Event::Stats(Policy::Enabled));
        options.update(Event::Copy(Policy::Enabled));
        options.update(Event::CopyTimeout(" 42 ".into()));
        let explicit = GenerationPolicy {
            stats: true,
            copy: true,
            copy_timeout: 42,
        };
        assert_eq!(options.generation_policy(&conf).unwrap(), explicit);
        conf.genpass.stats = true;
        conf.genpass.copy = true;
        conf.clipboard.timeout = 0;
        assert_eq!(options.generation_policy(&conf).unwrap(), explicit);
        options.update(Event::Stats(Policy::Disabled));
        options.update(Event::Copy(Policy::Disabled));
        assert_eq!(
            options.generation_policy(&conf).unwrap(),
            GenerationPolicy {
                stats: false,
                copy: false,
                copy_timeout: 42,
            }
        );
        options.update(Event::Stats(Policy::Default));
        options.update(Event::Copy(Policy::Default));
        options.update(Event::CopyTimeout(String::new()));
        assert_eq!(
            options.generation_policy(&conf).unwrap(),
            GenerationPolicy {
                stats: true,
                copy: false,
                copy_timeout: 0,
            }
        );
    }

    #[test]
    fn generation_timeout_matches_cli_u8_range_and_zero_disables_copying() {
        let conf = Config::default();
        let mut options = Options::default();
        options.update(Event::Copy(Policy::Enabled));
        for (input, expected) in [("0", 0), ("1", 1), ("255", 255)] {
            options.update(Event::CopyTimeout(input.into()));
            let policy = options.generation_policy(&conf).unwrap();
            assert_eq!(policy.copy_timeout, expected);
            assert_eq!(policy.copy, expected > 0);
        }
        for input in ["-1", "256", "1.5", "15s", "invalid"] {
            options.update(Event::CopyTimeout(input.into()));
            assert!(options.generation_policy(&conf).is_err(), "{input}");
            options.update(Event::Copy(Policy::Disabled));
            assert!(options.generation_policy(&conf).is_err(), "{input}");
        }
        options.update(Event::CopyTimeout(" ".into()));
        assert_eq!(options.copy_timeout(&conf).unwrap(), conf.clipboard.timeout);
    }
}
