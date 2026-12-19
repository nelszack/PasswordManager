//! The bundled fonts, and fallback fonts for characters they lack.
//!
//! The window starts with only the bundled UI and icon fonts instead of
//! scanning every system font. When text first contains a character neither
//! has, [`fallback`] loads system fonts until one has it: on Linux the one font
//! Fontconfig picks from its own cache; on Windows and macOS a few symbol and
//! emoji fonts, then (only if those lack it too) every system font, once.
//! That last scan runs on the UI thread while the text is shaped, so the
//! first such character stalls one frame for the length of the scan; the UI's
//! own strings stay within the candidates.

use iced::advanced::graphics::text::{self, cosmic_text::fontdb};

/// The UI font: Fira Sans (SIL Open Font License 1.1, see
/// assets/LICENSE-fira-sans.txt).
pub(super) const UI_FONT: iced::Font = iced::Font::with_name("Fira Sans");
pub(super) const UI_FONT_BYTES: &[u8] = include_bytes!("../../../../assets/FiraSans-Regular.ttf");
/// The Material Icons subset (Apache 2.0, see assets/LICENSE-material-icons.txt).
pub(super) const ICON_FONT: iced::Font = iced::Font::with_name("Material Icons");
pub(super) const ICON_FONT_BYTES: &[u8] = include_bytes!("../../../../assets/material-icons.ttf");

/// Replace the system font scan with lazy fallback. Call before anything
/// creates the font system (the window, or an offscreen render).
pub(super) fn install() {
    let _ = text::set_fallback(fallback);
}

/// Load a font that may have `c`; returns whether anything was loaded. Iced
/// calls this again while the loaded fonts still lack `c`.
fn fallback(database: &mut fontdb::Database, c: char) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::{collections::HashSet, path::PathBuf, sync::Mutex};
        static LOADED: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
        let Some(path) = fontconfig::font_for(c) else {
            return false;
        };
        let mut loaded = LOADED.lock().unwrap_or_else(|error| error.into_inner());
        loaded.get_or_insert_with(HashSet::new).insert(path.clone())
            && database.load_font_file(&path).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::sync::Mutex;
        // How many of the steps below have run: each candidate file, then the scan.
        static STEP: Mutex<usize> = Mutex::new(0);
        let _ = c;
        let candidates = candidates();
        let mut step = STEP.lock().unwrap_or_else(|error| error.into_inner());
        while let Some(path) = candidates.get(*step) {
            *step += 1;
            if database.load_font_file(path).is_ok() {
                return true;
            }
        }
        if *step > candidates.len() {
            return false;
        }
        *step += 1;
        database.load_system_fonts();
        true
    }
}

/// System fonts that cover what Fira Sans lacks in the UI (check marks, stars,
/// emoji), tried before scanning every system font.
#[cfg(not(target_os = "linux"))]
fn candidates() -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let fonts = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .join("Fonts");
        ["seguisym.ttf", "seguiemj.ttf", "segoeui.ttf"]
            .into_iter()
            .map(|file| fonts.join(file))
            .collect()
    }
    #[cfg(target_os = "macos")]
    {
        [
            "/System/Library/Fonts/Apple Symbols.ttf",
            "/System/Library/Fonts/Apple Color Emoji.ttc",
            "/System/Library/Fonts/Helvetica.ttc",
        ]
        .into_iter()
        .map(std::path::PathBuf::from)
        .collect()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
mod fontconfig {
    //! One Fontconfig match per character, answered from Fontconfig's cache.

    use fontconfig_sys::{constants::*, *};
    use std::{
        ffi::CStr,
        os::unix::ffi::OsStrExt,
        path::PathBuf,
        ptr::{self, NonNull},
    };

    /// A pattern destroyed on drop.
    struct Pattern(NonNull<FcPattern>);

    impl Drop for Pattern {
        fn drop(&mut self) {
            // SAFETY: the pattern is owned and destroyed once.
            unsafe { FcPatternDestroy(self.0.as_ptr()) };
        }
    }

    /// The file of the scalable font Fontconfig prefers for `c`, if that
    /// font has `c`.
    pub(super) fn font_for(c: char) -> Option<PathBuf> {
        // SAFETY: every pointer passed to Fontconfig is either null (the
        // current configuration) or owned here; the charset is copied into the
        // pattern, and values read from the match are copied before it drops.
        unsafe {
            let pattern = Pattern(NonNull::new(FcPatternCreate())?);
            let charset = FcCharSetCreate();
            if charset.is_null() {
                return None;
            }
            FcCharSetAddChar(charset, c as FcChar32);
            let added = FcPatternAddCharSet(pattern.0.as_ptr(), FC_CHARSET.as_ptr(), charset);
            FcCharSetDestroy(charset);
            if added == 0
                || FcPatternAddBool(pattern.0.as_ptr(), FC_SCALABLE.as_ptr(), 1) == 0
                || FcConfigSubstitute(ptr::null_mut(), pattern.0.as_ptr(), FcMatchPattern) == 0
            {
                return None;
            }
            FcDefaultSubstitute(pattern.0.as_ptr());
            let mut result = FcResultNoMatch;
            let found = Pattern(NonNull::new(FcFontMatch(
                ptr::null_mut(),
                pattern.0.as_ptr(),
                &mut result,
            ))?);
            let mut coverage = ptr::null_mut();
            if FcPatternGetCharSet(found.0.as_ptr(), FC_CHARSET.as_ptr(), 0, &mut coverage)
                != FcResultMatch
                || FcCharSetHasChar(coverage, c as FcChar32) == 0
            {
                return None;
            }
            let mut file = ptr::null_mut();
            if FcPatternGetString(found.0.as_ptr(), FC_FILE.as_ptr(), 0, &mut file) != FcResultMatch
            {
                return None;
            }
            Some(PathBuf::from(std::ffi::OsStr::from_bytes(
                CStr::from_ptr(file.cast()).to_bytes(),
            )))
        }
    }
}

/// Load the bundled fonts the way the window does at startup, and return a
/// renderer whose default font is the UI font, for offscreen renders.
#[cfg(test)]
pub(super) fn test_renderer() -> iced::Renderer {
    install();
    let mut font_system = text::font_system().write().expect("font system");
    font_system.load_font(std::borrow::Cow::Borrowed(UI_FONT_BYTES));
    font_system.load_font(std::borrow::Cow::Borrowed(ICON_FONT_BYTES));
    drop(font_system);
    iced::Renderer::new(UI_FONT, iced::Pixels(16.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use text::cosmic_text;

    #[test]
    fn the_ui_font_covers_the_interface_text_without_fallback() {
        let mut database = fontdb::Database::new();
        database.load_font_data(UI_FONT_BYTES.to_vec());
        let face = database.faces().next().expect("the bundled UI font parses");
        assert_eq!(face.families[0].0, "Fira Sans");
        let font = cosmic_text::Font::new(&database, face.id, face.weight).expect("font");
        let charmap = font.as_swash().charmap();
        // Printable ASCII and the punctuation the interface's own strings use;
        // the check mark and star in list rows come from a fallback font.
        let missing: String = (' '..='~')
            .chain("·…•–—→“”’éÉÜü".chars())
            .filter(|&c| charmap.map(c) == 0)
            .collect();
        assert!(missing.is_empty(), "Fira Sans lacks {missing:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fontconfig_answers_only_with_fonts_that_have_the_character() {
        // No font assigns the last plane-16 private-use code point.
        assert_eq!(fontconfig::font_for('\u{10FFFD}'), None);
        if let Some(path) = fontconfig::font_for('A') {
            assert!(path.is_file(), "{}", path.display());
        }
    }
}
