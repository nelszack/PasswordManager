# iced_graphics 0.14.0

- `0001-add-license-file`: Iced's MIT license, which the published crate omits.
- `0002-lazy-font-fallback`: `text::set_fallback(fallback)`, called before the
  font system exists, starts it with only the embedded fonts (and those the
  application loads with `FontSystem::load_font`) instead of
  `cosmic_text::FontSystem::new`'s scan of every system font. Before text is
  shaped (paragraphs, rich text, cached text, editor contents, typed and pasted
  editor input), `text::cover` checks each character not seen before against
  the loaded fonts' character maps and, if none maps it, calls `fallback` with
  the font database until one does or `fallback` returns `false`. Control,
  format and variation-selector characters are skipped. Fonts load before
  shaping, so nothing is laid out twice and the font-system version is
  unchanged. Without `set_fallback`, behavior is upstream's.

The desktop app installs the fallback in `crates/pm-desktop/src/gui/fonts.rs`
(Fontconfig on Linux; a few known fonts, then a one-time scan, elsewhere).
cosmic-text's own fallback then finds the loaded font when it shapes the run.
