use crate::core::alignment;
use crate::core::text::{Alignment, Shaping};
use crate::core::{Color, Font, Pixels, Point, Rectangle, Transformation};
use crate::graphics::text::cache::{self, Cache};
use crate::graphics::text::editor;
use crate::graphics::text::font_system;
use crate::graphics::text::paragraph;

use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::hash_map;

#[derive(Debug)]
pub struct Pipeline {
    glyph_cache: GlyphCache,
    cache: RefCell<Cache>,
    /// Kept across draws: its scale context caches the hinting instance of
    /// each font and size, which glyph rasterization would otherwise rebuild
    /// (running the font's hinting programs) for every paragraph.
    swash: cosmic_text::SwashCache,
}

impl Pipeline {
    pub fn new() -> Self {
        Pipeline {
            glyph_cache: GlyphCache::new(),
            cache: RefCell::new(Cache::new()),
            swash: cosmic_text::SwashCache::new(),
        }
    }

    // TODO: Shared engine
    #[allow(dead_code)]
    pub fn load_font(&mut self, bytes: Cow<'static, [u8]>) {
        font_system()
            .write()
            .expect("Write font system")
            .load_font(bytes);

        self.cache = RefCell::new(Cache::new());
    }

    pub fn draw_paragraph(
        &mut self,
        paragraph: &paragraph::Weak,
        position: Point,
        color: Color,
        pixels: &mut tiny_skia::PixmapMut<'_>,
        clip_mask: Option<&tiny_skia::Mask>,
        transformation: Transformation,
    ) {
        let Some(paragraph) = paragraph.upgrade() else {
            return;
        };

        let mut font_system = font_system().write().expect("Write font system");

        draw(
            font_system.raw(),
            &mut self.glyph_cache,
            &mut self.swash,
            paragraph.buffer(),
            position,
            color,
            pixels,
            clip_mask,
            transformation,
        );
    }

    pub fn draw_editor(
        &mut self,
        editor: &editor::Weak,
        position: Point,
        color: Color,
        pixels: &mut tiny_skia::PixmapMut<'_>,
        clip_mask: Option<&tiny_skia::Mask>,
        transformation: Transformation,
    ) {
        let Some(editor) = editor.upgrade() else {
            return;
        };

        let mut font_system = font_system().write().expect("Write font system");

        draw(
            font_system.raw(),
            &mut self.glyph_cache,
            &mut self.swash,
            editor.buffer(),
            position,
            color,
            pixels,
            clip_mask,
            transformation,
        );
    }

    pub fn draw_cached(
        &mut self,
        content: &str,
        bounds: Rectangle,
        color: Color,
        size: Pixels,
        line_height: Pixels,
        font: Font,
        align_x: Alignment,
        align_y: alignment::Vertical,
        shaping: Shaping,
        pixels: &mut tiny_skia::PixmapMut<'_>,
        clip_mask: Option<&tiny_skia::Mask>,
        transformation: Transformation,
    ) {
        let line_height = f32::from(line_height);

        let mut font_system = font_system().write().expect("Write font system");
        let font_system = font_system.raw();

        let key = cache::Key {
            bounds: bounds.size(),
            content,
            font,
            size: size.into(),
            line_height,
            shaping,
            align_x,
        };

        let (_, entry) = self.cache.get_mut().allocate(font_system, key);

        let width = entry.min_bounds.width;
        let height = entry.min_bounds.height;

        let x = match align_x {
            Alignment::Default | Alignment::Left | Alignment::Justified => {
                bounds.x
            }
            Alignment::Center => bounds.x - width / 2.0,
            Alignment::Right => bounds.x - width,
        };

        let y = match align_y {
            alignment::Vertical::Top => bounds.y,
            alignment::Vertical::Center => bounds.y - height / 2.0,
            alignment::Vertical::Bottom => bounds.y - height,
        };

        draw(
            font_system,
            &mut self.glyph_cache,
            &mut self.swash,
            &entry.buffer,
            Point::new(x, y),
            color,
            pixels,
            clip_mask,
            transformation,
        );
    }

    pub fn draw_raw(
        &mut self,
        buffer: &cosmic_text::Buffer,
        position: Point,
        color: Color,
        pixels: &mut tiny_skia::PixmapMut<'_>,
        clip_mask: Option<&tiny_skia::Mask>,
        transformation: Transformation,
    ) {
        let mut font_system = font_system().write().expect("Write font system");

        draw(
            font_system.raw(),
            &mut self.glyph_cache,
            &mut self.swash,
            buffer,
            position,
            color,
            pixels,
            clip_mask,
            transformation,
        );
    }

    pub fn trim_cache(&mut self) {
        self.cache.get_mut().trim();
        self.glyph_cache.trim();
    }
}

fn draw(
    font_system: &mut cosmic_text::FontSystem,
    glyph_cache: &mut GlyphCache,
    swash: &mut cosmic_text::SwashCache,
    buffer: &cosmic_text::Buffer,
    position: Point,
    color: Color,
    pixels: &mut tiny_skia::PixmapMut<'_>,
    clip_mask: Option<&tiny_skia::Mask>,
    transformation: Transformation,
) {
    let position = position * transformation;

    for run in buffer.layout_runs() {
        for glyph in run.glyphs {
            let physical_glyph = glyph.physical(
                (position.x, position.y),
                transformation.scale_factor(),
            );

            if let Some((buffer, placement)) = glyph_cache.allocate(
                physical_glyph.cache_key,
                glyph.color_opt.map(from_color).unwrap_or(color),
                font_system,
                swash,
            ) {
                let pixmap = tiny_skia::PixmapRef::from_bytes(
                    buffer,
                    placement.width,
                    placement.height,
                )
                .expect("Create glyph pixel map");

                let opacity = color.a
                    * glyph
                        .color_opt
                        .map(|c| c.a() as f32 / 255.0)
                        .unwrap_or(1.0);

                blit_glyph(
                    pixels,
                    physical_glyph.x + placement.left,
                    physical_glyph.y - placement.top
                        + (run.line_y * transformation.scale_factor()).round()
                            as i32,
                    pixmap,
                    opacity,
                    clip_mask,
                );
            }
        }
    }
}

/// Draws a premultiplied glyph image at an integer position with source-over
/// blending.
///
/// The result is exactly that of [`tiny_skia::PixmapMut::draw_pixmap`] with the
/// default (nearest) paint, which builds a pattern shader and compiles raster
/// pipelines for every glyph and then blends it in the floating-point pipeline.
/// Glyphs are small and drawn by the hundred per frame, so that setup dominated
/// text rendering. The arithmetic below follows the pipeline's stages (gather,
/// clip-mask scaling, source-over and store) operation by operation. Anything
/// else (partial opacity, oversized targets, mismatched masks) still goes
/// through `draw_pixmap`, as do glyphs crossing the top or left edge of the
/// target: `draw_pixmap` shifts those inward instead of clipping them.
pub(crate) fn blit_glyph(
    pixels: &mut tiny_skia::PixmapMut<'_>,
    x: i32,
    y: i32,
    glyph: tiny_skia::PixmapRef<'_>,
    opacity: f32,
    clip_mask: Option<&tiny_skia::Mask>,
) {
    // `draw_pixmap` tiles targets beyond this size, and ignores masks of
    // another size; leave those cases to it.
    const MAX_UNTILED: u32 = 8191;

    let (width, height) = (pixels.width(), pixels.height());

    if opacity != 1.0
        || x < 0
        || y < 0
        || width > MAX_UNTILED
        || height > MAX_UNTILED
        || clip_mask.is_some_and(|mask| {
            mask.width() != width || mask.height() != height
        })
    {
        pixels.draw_pixmap(
            x,
            y,
            glyph,
            &tiny_skia::PixmapPaint {
                opacity,
                ..tiny_skia::PixmapPaint::default()
            },
            tiny_skia::Transform::identity(),
            clip_mask,
        );
        return;
    }

    // The pipeline's 8-bit to float factor, and its float to 8-bit store.
    const FACTOR: f32 = 1.0 / 255.0;
    let store = |value: f32| {
        (value.max(0.0).min(1.0) * 255.0).round_ties_even() as i32 as u8
    };

    let glyph_width = glyph.width() as usize;
    let (left, top) = (x as usize, y as usize);
    let right = (left + glyph_width).min(width as usize);
    let bottom = (top + glyph.height() as usize).min(height as usize);

    let source = glyph.data();
    let stride = width as usize;
    let mask = clip_mask.map(tiny_skia::Mask::data);
    let target = pixels.data_mut();

    for row in top..bottom {
        let source_row = (row - top) * glyph_width;
        let target_row = row * stride;

        for column in left..right {
            let from = (source_row + column - left) * 4;
            let src = &source[from..from + 4];

            // A transparent glyph pixel blends to the unchanged destination
            // (the store rounds every 8-bit value back to itself).
            if src == [0, 0, 0, 0] {
                continue;
            }

            let index = target_row + column;
            let mut s = [
                f32::from(src[0]) * FACTOR,
                f32::from(src[1]) * FACTOR,
                f32::from(src[2]) * FACTOR,
                f32::from(src[3]) * FACTOR,
            ];

            if let Some(mask) = mask {
                let coverage = f32::from(mask[index]) / 255.0;

                if coverage == 0.0 {
                    continue;
                }

                for channel in &mut s {
                    *channel *= coverage;
                }
            }

            let inverse = 1.0 - s[3];
            let dst = &mut target[index * 4..index * 4 + 4];

            for (d, s) in dst.iter_mut().zip(s) {
                *d = store(f32::from(*d) * FACTOR * inverse + s);
            }
        }
    }
}

fn from_color(color: cosmic_text::Color) -> Color {
    let [r, g, b, a] = color.as_rgba();

    Color::from_rgba8(r, g, b, a as f32 / 255.0)
}

const EMPTY_PLACEMENT: cosmic_text::Placement = cosmic_text::Placement {
    left: 0,
    top: 0,
    width: 0,
    height: 0,
};

#[derive(Debug, Clone, Default)]
struct GlyphCache {
    entries: FxHashMap<
        (cosmic_text::CacheKey, [u8; 3]),
        (Vec<u32>, cosmic_text::Placement),
    >,
    recently_used: FxHashSet<(cosmic_text::CacheKey, [u8; 3])>,
    trim_count: usize,
}

impl GlyphCache {
    const TRIM_INTERVAL: usize = 300;
    const CAPACITY_LIMIT: usize = 16 * 1024;

    fn new() -> Self {
        GlyphCache::default()
    }

    fn allocate(
        &mut self,
        cache_key: cosmic_text::CacheKey,
        color: Color,
        font_system: &mut cosmic_text::FontSystem,
        swash: &mut cosmic_text::SwashCache,
    ) -> Option<(&[u8], cosmic_text::Placement)> {
        let [r, g, b, _a] = color.into_rgba8();
        let key = (cache_key, [r, g, b]);

        if let hash_map::Entry::Vacant(entry) = self.entries.entry(key) {
            // TODO: Outline support
            let image = swash
                .get_image_uncached(font_system, cache_key)
                .filter(|image| {
                    image.placement.width > 0 && image.placement.height > 0
                });

            // Glyphs without an image (spaces, mostly) are remembered as
            // empty entries; otherwise every frame would scale and hint
            // their outlines again only to draw nothing.
            let Some(image) = image else {
                let _ = entry.insert((Vec::new(), EMPTY_PLACEMENT));
                let _ = self.recently_used.insert(key);
                return None;
            };

            let glyph_size = image.placement.width as usize
                * image.placement.height as usize;

            let mut buffer = vec![0u32; glyph_size];

            match image.content {
                cosmic_text::SwashContent::Mask => {
                    let mut i = 0;

                    // TODO: Blend alpha

                    for _y in 0..image.placement.height {
                        for _x in 0..image.placement.width {
                            buffer[i] = bytemuck::cast(
                                tiny_skia::ColorU8::from_rgba(
                                    b,
                                    g,
                                    r,
                                    image.data[i],
                                )
                                .premultiply(),
                            );

                            i += 1;
                        }
                    }
                }
                cosmic_text::SwashContent::Color => {
                    let mut i = 0;

                    for _y in 0..image.placement.height {
                        for _x in 0..image.placement.width {
                            // TODO: Blend alpha
                            buffer[i >> 2] = bytemuck::cast(
                                tiny_skia::ColorU8::from_rgba(
                                    image.data[i + 2],
                                    image.data[i + 1],
                                    image.data[i],
                                    image.data[i + 3],
                                )
                                .premultiply(),
                            );

                            i += 4;
                        }
                    }
                }
                cosmic_text::SwashContent::SubpixelMask => {
                    // TODO
                }
            }

            let _ = entry.insert((buffer, image.placement));
        }

        let _ = self.recently_used.insert(key);

        self.entries
            .get(&key)
            .filter(|(buffer, _)| !buffer.is_empty())
            .map(|(buffer, placement)| {
                (bytemuck::cast_slice(buffer.as_slice()), *placement)
            })
    }

    pub fn trim(&mut self) {
        if self.trim_count > Self::TRIM_INTERVAL
            || self.recently_used.len() >= Self::CAPACITY_LIMIT
        {
            self.entries
                .retain(|key, _| self.recently_used.contains(key));

            self.recently_used.clear();

            self.entries.shrink_to(Self::CAPACITY_LIMIT);
            self.recently_used.shrink_to(Self::CAPACITY_LIMIT);

            self.trim_count = 0;
        } else {
            self.trim_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Glyphs without an image are cached as empty entries, so drawing the
    /// same text again does not rasterize them again.
    #[test]
    fn glyphs_without_images_are_cached() {
        let mut fonts = font_system().write().expect("Write font system");
        let font_system = fonts.raw();
        let mut buffer = cosmic_text::Buffer::new(
            font_system,
            cosmic_text::Metrics::new(16.0, 20.0),
        );
        buffer.set_text(
            font_system,
            "a b",
            &cosmic_text::Attrs::new(),
            cosmic_text::Shaping::Advanced,
            None,
        );
        buffer.shape_until_scroll(font_system, false);

        let keys: Vec<_> = buffer
            .layout_runs()
            .flat_map(|run| run.glyphs.iter())
            .map(|glyph| glyph.physical((0.0, 0.0), 1.0).cache_key)
            .collect();
        assert_eq!(keys.len(), 3);

        let mut cache = GlyphCache::new();
        let mut swash = cosmic_text::SwashCache::new();
        let drawn: Vec<bool> = keys
            .iter()
            .map(|key| {
                cache
                    .allocate(*key, Color::BLACK, font_system, &mut swash)
                    .is_some()
            })
            .collect();
        assert_eq!(drawn, [true, false, true]);
        assert_eq!(cache.entries.len(), 3);

        // Cached: the same answers, without new entries.
        for (key, drawn) in keys.iter().zip(drawn) {
            assert_eq!(
                cache
                    .allocate(*key, Color::BLACK, font_system, &mut swash)
                    .is_some(),
                drawn
            );
        }
        assert_eq!(cache.entries.len(), 3);
    }
}
