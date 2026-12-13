# Local Iced software-renderer patch

This is the crates.io `iced_tiny_skia` 0.14.1 source from Iced commit
`0ecf60664df7b8ac7d7aef5f7279d5323027f693` (`tiny_skia/`), with its MIT license.
The root manifest selects it through `[patch.crates-io]`.

## Redraw fix

`Renderer::draw` (`src/lib.rs`): damage rectangles round outward to physical
pixels before clearing and repainting. Upstream clears fractional rectangles
without antialiasing, which can leave partially covered pixels from old controls
along scrollable clip edges. These appear as blue lines across different GUI
screens, and disappear on a full redraw. Rounding happens after display scaling,
so it also covers fractional DPI scales.

## Rendering speed

These changes keep every pixel identical to the upstream renderer; they only
remove repeated work from each frame.

- Clip masks (`engine::ClipMask`): upstream clears the whole window-sized mask
  and refills a rectangle for every layer, primitive group and clipped text,
  whether or not anything drawn there reads the mask. The mask is now rendered
  when a masked draw first needs it, only if its rectangle changed, and only the
  previous rectangle's pixels are cleared.
- Glyphs (`text::blit_glyph`): upstream draws each glyph with
  `PixmapMut::draw_pixmap`, which builds a pattern shader and compiles three
  raster pipelines per glyph before blending in the floating-point pipeline.
  Glyphs are blended directly with the same arithmetic, stage by stage. Partial
  opacity, glyphs crossing the top or left edge (which `draw_pixmap` shifts
  instead of clipping), oversized targets and mismatched masks still use
  `draw_pixmap`.
- Glyph rasterization keeps one `cosmic_text::SwashCache` for the renderer
  instead of one per paragraph, so the scaler's hinting instances (built by
  running each font's hinting programs) are reused when new glyphs appear.
- Glyphs without an image (spaces) are cached as empty entries. Upstream
  caches only glyphs with pixels, so every space was scaled and hinted again
  on every frame.
- Quads with a fully transparent solid background (bordered controls without
  a fill) skip the fill: source-over with zero alpha leaves every pixel as it
  was, but upstream still runs an anti-aliased fill over the whole quad.
- `screenshot` renders straight into the returned buffer and swaps BGRA to
  RGBA in place, instead of converting into a second full-size buffer.
  It also keeps its window-sized clip mask for the next screenshot of the
  same size instead of allocating and zeroing a new one.

`src/tests.rs` compares incremental scrolling with full redraws at multiple clip
positions and display scales, including controls crossing clip boundaries. It
fails against the unmodified renderer. It also checks the lazily rendered clip
masks against eagerly cleared ones, and blitted glyphs against `draw_pixmap` for
thousands of random glyphs, backgrounds, positions and clip masks, and that
transparent fills of random rounded rectangles change no pixel. Run it from
the project root:

```sh
cargo test --locked -p iced_tiny_skia --lib
```

`python3 scripts/gui_screenshots.py --baseline <revision>` renders every GUI
screen with both renderers and reports any pixel that differs.

When upgrading Iced, check whether the upstream renderer passes the redraw
regression before removing the local copy, and keep the equality tests for any
speed change that is carried forward.
