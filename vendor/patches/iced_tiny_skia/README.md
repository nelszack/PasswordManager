# iced_tiny_skia 0.14.1

From Iced commit `0ecf606` (`tiny_skia/`, see `.cargo_vcs_info.json`).

- `0001-add-license-file`: Iced's MIT license.
- `0002-round-damage-to-whole-pixels`: `Renderer::draw` rounds damage
  rectangles outward to physical pixels before clearing and repainting.
  Upstream clears fractional rectangles without antialiasing, which left
  partially covered pixels from old controls along scrollable clip edges (blue
  lines across GUI screens that vanished on a full redraw). Rounding happens
  after display scaling, so fractional DPI scales are covered too.
- `0003-render-speed`: removes repeated per-frame work; every pixel stays
  identical to the upstream renderer.
  - Clip masks (`engine::ClipMask`) are rendered when a masked draw first needs
    them, only if their rectangle changed, clearing only the previous
    rectangle, instead of clearing the window-sized mask and refilling it for
    every layer, primitive group and clipped text.
  - Glyphs (`text::blit_glyph`) are blended directly with the same arithmetic
    instead of `PixmapMut::draw_pixmap`, which built a shader and three raster
    pipelines per glyph. Partial opacity, glyphs crossing the top or left edge,
    oversized targets and mismatched masks still use `draw_pixmap`.
  - One `cosmic_text::SwashCache` for the renderer instead of one per
    paragraph, so hinting instances are reused; glyphs without an image
    (spaces) are cached as empty entries instead of being scaled every frame.
  - Quads with a fully transparent solid background skip their fill.
  - `screenshot` renders straight into the returned buffer, swaps BGRA to RGBA
    in place, and keeps its clip mask for the next screenshot of the same size.
- `0004-clip-and-background-fixes`: on Iced's master branch (0.15 development)
  but not in a 0.14 release, plus one local fix:
  - Background per frame (iced `82b06a6`): each kept buffer remembers the
    background it was drawn with, so with buffer ages above one a buffer drawn
    before a theme switch is repainted in full instead of diffed against the
    new background.
  - Text editors always clip (iced `2317011`): the last visible line can be
    taller than the editor's remaining bounds; upstream skipped the clip when
    the bounds were inside the clip and drew that line into the padding.
  - Raw text sets its own clip (local): raw text read the shared mask without
    setting it, so after an editor it was clipped to that editor's rectangle.
  Iced `d9ea120` (expanding layer bounds for quad damage) is not needed: damage
  is already rounded outward to whole pixels.
- `0005-redraw-regression-tests`: `src/tests.rs` compares incremental redraws
  with full redraws at several clip positions and display scales (it fails
  against the unmodified renderer), checks lazily rendered clip masks against
  eagerly cleared ones, blitted glyphs against `draw_pixmap` for thousands of
  random cases, transparent fills, quads flush with a layer edge, editor and raw
  text clipping, and buffers reused with an older background.

```sh
cargo test --locked -p iced_tiny_skia --lib
python3 scripts/gui_screenshots.py --baseline <revision>   # every screen, pixel diff
```

When upgrading Iced, check whether the upstream renderer passes the redraw
regression before dropping `0002`, and keep the equality tests for any speed
change that is carried forward.
