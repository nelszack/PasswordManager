# Local Iced software-renderer patch

This is the crates.io `iced_tiny_skia` 0.14.1 source from Iced commit
`0ecf60664df7b8ac7d7aef5f7279d5323027f693` (`tiny_skia/`), with its MIT license.
The root manifest selects it through `[patch.crates-io]`.

Canvas geometry (`geometry` feature), raster images (`image`) and SVG
(`svg`, with its `resvg` dependency) were pruned; the application enables none
of them. Only they produced path primitives, images, and grouped or cached text
items, so layers now hold just quads and individual text items, and the
primitive and image drawing paths are gone. Drawing order, damage and clipping
for quads and text are unchanged. The feature names remain because
`iced_renderer` forwards to them; enabling one is a compile error.

## Redraw fix

`Renderer::draw` (`src/lib.rs`): damage rectangles round outward to physical
pixels before clearing and repainting. Upstream clears fractional rectangles
without antialiasing, which can leave partially covered pixels from old controls
along scrollable clip edges. These appear as blue lines across different GUI
screens, and disappear on a full redraw. Rounding happens after display scaling,
so it also covers fractional DPI scales.

## Fixes from upstream master

These are on Iced's master branch (0.15 development) but not in a 0.14 release.

- Background per frame (`window/compositor.rs`, iced `82b06a6`): each kept
  buffer remembers the background it was drawn with. The surface previously
  kept only the newest background, so with a buffer age above one, a buffer
  drawn before a theme switch was diffed as if it had the new background and
  only partly repainted.
- Text editors always clip (`engine.rs`, iced `2317011`): the text editor
  passes its own bounds as the clip, and the last visible line can be taller
  than the space left in them. Upstream skipped the clip mask when the
  editor's bounds were inside the clip, so that line was drawn into the
  padding below the field.
- Raw text sets its own clip (local): text items share one clip mask, and
  the paragraph, cached and editor branches leave it on their own clip. Raw
  text read the mask without setting it, so raw text crossing the layer edge
  after an editor (or a clipped paragraph) was clipped to that item's
  rectangle and could disappear.

Iced `d9ea120` (expanding layer bounds for quad damage) is not needed here:
damage rectangles are already rounded outward to whole pixels, which keeps the
pixel it adds. A test covers quads flush with a layer edge.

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
transparent fills of random rounded rectangles change no pixel. It checks
that quads flush with a layer edge redraw incrementally like a full redraw,
that a text editor draws nothing outside its clip (it fails against the 0.14
engine), that raw text after an editor keeps its own clip, and that a reused buffer with an older background is repainted in
full. Run it from
the project root:

```sh
cargo test --locked -p iced_tiny_skia --lib
```

`python3 scripts/gui_screenshots.py --baseline <revision>` renders every GUI
screen with both renderers and reports any pixel that differs.

When upgrading Iced, check whether the upstream renderer passes the redraw
regression before removing the local copy, and keep the equality tests for any
speed change that is carried forward.
