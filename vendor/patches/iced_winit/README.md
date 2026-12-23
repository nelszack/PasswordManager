# iced_winit 0.14.1

- `0001-add-license-file`: Iced's MIT license.
- `0002-crossfont-titlebar-backend`: the `wayland` feature forwards to Winit's
  `wayland-csd-adwaita-crossfont` instead of `wayland-csd-adwaita`. Decorated
  Wayland windows keep their title text but render it through the maintained
  FreeType/Fontconfig backend instead of the ab_glyph/owned_ttf_parser path to
  the unmaintained ttf-parser crate. Linux desktop builds therefore need
  pkg-config and the Fontconfig and FreeType development packages.
- `0003-futures-channel-try-recv`: two event-queue reads use futures-channel's
  `try_recv` instead of the deprecated `try_next`, with the same empty/closed
  queue behavior.
- `0004-accesskit-bridge`: the optional `a11y` feature adds the AccessKit
  platform adapter, semantic tree builder and action routing (`src/a11y.rs`),
  adapted from Daniel Hedlund's fork, commit
  [`68c3226`](https://github.com/dhedlund/iced/tree/68c3226f8c13a247a5225aa788e35ccddbeeb5fe),
  ported to AccessKit 0.24 and protected password roles. It omits the fork's
  runtime announcement action. AccessKit's Tokio backend is selected with
  default features off, so no second executor stack is pulled in.
  Ordinary editable values include text runs with grapheme byte lengths so
  AT-SPI can read them; single-line fields and multiline editors expose caret
  and selection and route selection requests to their owning widget (requests
  naming another input's text run are ignored). Text runs follow stored newline
  boundaries; soft-wrapped line geometry is not exported. The root transform
  applies the display/interface scale for platform coordinates.

Exposing a tree is not full accessibility: screen-reader, keyboard, focus,
scrolling, menu and secret-masking checks remain necessary on each platform
(`scripts/test_gui_accessibility.py`). When upgrading Iced/Winit, check whether
upstream's titlebar backend still needs ttf-parser before dropping `0002`, and
test decorated Wayland title text and window controls when changing it.
