use super::*;
use crate::core::Renderer as _;
use crate::graphics::damage;

fn scene(
    renderer: &mut Renderer,
    viewport: &Viewport,
    origin: f32,
    offset: f32,
) {
    renderer.reset(Rectangle::with_size(viewport.logical_size()));
    renderer.fill_quad(
        renderer::Quad {
            bounds: Rectangle::with_size(viewport.logical_size()),
            ..renderer::Quad::default()
        },
        Color::from_rgb8(48, 50, 73),
    );
    renderer.start_layer(Rectangle {
        x: origin,
        y: origin,
        width: 60.0,
        height: 70.0,
    });
    renderer.fill_quad(
        renderer::Quad {
            bounds: Rectangle {
                x: origin,
                y: origin + 5.0 - offset,
                width: 30.0,
                height: 16.0,
            },
            border: core::border::rounded(2),
            ..renderer::Quad::default()
        },
        Color::from_rgb8(42, 195, 222),
    );
    renderer.end_layer();
}

#[test]
fn scrolling_fractional_clip_edges_matches_a_full_redraw() {
    for scale in [1.0, 1.25, 1.5, 2.0] {
        for origin in [10.0, 10.2, 10.4, 10.6, 10.8] {
            let viewport =
                Viewport::with_physical_size(Size::new(128, 128), scale);
            let full = Rectangle::with_size(viewport.logical_size());
            let mut renderer = Renderer::new(Font::default(), Pixels(16.0));
            let mut pixels = tiny_skia::Pixmap::new(128, 128).unwrap();
            let mut mask = tiny_skia::Mask::new(128, 128).unwrap();
            scene(&mut renderer, &viewport, origin, 0.0);
            renderer.draw(
                &mut pixels.as_mut(),
                &mut mask,
                &viewport,
                &[full],
                Color::BLACK,
            );

            for offset in [-25.0, 4.8, 12.0, 22.0, 0.0] {
                let previous = renderer.layers().to_vec();
                scene(&mut renderer, &viewport, origin, offset);
                let damage = damage::group(
                    damage::diff(
                        &previous,
                        renderer.layers(),
                        |layer| vec![layer.bounds],
                        Layer::damage,
                    ),
                    full,
                );
                renderer.draw(
                    &mut pixels.as_mut(),
                    &mut mask,
                    &viewport,
                    &damage,
                    Color::BLACK,
                );

                let mut expected = tiny_skia::Pixmap::new(128, 128).unwrap();
                renderer.draw(
                    &mut expected.as_mut(),
                    &mut mask,
                    &viewport,
                    &[full],
                    Color::BLACK,
                );
                let mismatch = pixels
                    .pixels()
                    .iter()
                    .zip(expected.pixels())
                    .position(|(a, b)| a != b);
                assert!(
                    mismatch.is_none(),
                    "incremental redraw left stale pixels: scale={scale}, origin={origin}, offset={offset}, pixel={:?}",
                    mismatch.map(|i| (i % 128, i / 128))
                );
            }
        }
    }
}

/// A quad flush with the edge of its layer changes colour. Its damage must
/// keep the antialiasing pixel the quad is expanded by, rather than clipping
/// it to the layer's own bounds.
#[test]
fn quads_flush_with_a_layer_edge_match_a_full_redraw() {
    fn edge_scene(
        renderer: &mut Renderer,
        viewport: &Viewport,
        origin: f32,
        color: Color,
    ) {
        let layer = Rectangle {
            x: origin,
            y: origin,
            width: 40.0,
            height: 30.0,
        };
        renderer.reset(Rectangle::with_size(viewport.logical_size()));
        renderer.start_layer(layer);
        renderer.fill_quad(
            renderer::Quad {
                bounds: layer,
                border: core::border::rounded(4),
                ..renderer::Quad::default()
            },
            color,
        );
        renderer.end_layer();
    }

    for scale in [1.0, 1.25, 1.5, 2.0] {
        for origin in [10.0, 10.3, 10.5, 10.7] {
            let viewport =
                Viewport::with_physical_size(Size::new(96, 96), scale);
            let full = Rectangle::with_size(viewport.logical_size());
            let mut renderer = Renderer::new(Font::default(), Pixels(16.0));
            let mut pixels = tiny_skia::Pixmap::new(96, 96).unwrap();
            let mut mask = tiny_skia::Mask::new(96, 96).unwrap();
            let colors = [
                Color::from_rgb8(42, 195, 222),
                Color::from_rgb8(240, 90, 40),
                Color::from_rgb8(42, 195, 222),
            ];
            edge_scene(&mut renderer, &viewport, origin, colors[0]);
            renderer.draw(
                &mut pixels.as_mut(),
                &mut mask,
                &viewport,
                &[full],
                Color::BLACK,
            );

            for color in &colors[1..] {
                let previous = renderer.layers().to_vec();
                edge_scene(&mut renderer, &viewport, origin, *color);
                let damage = damage::group(
                    damage::diff(
                        &previous,
                        renderer.layers(),
                        |layer| vec![layer.bounds],
                        Layer::damage,
                    ),
                    full,
                );
                renderer.draw(
                    &mut pixels.as_mut(),
                    &mut mask,
                    &viewport,
                    &damage,
                    Color::BLACK,
                );

                let mut expected = tiny_skia::Pixmap::new(96, 96).unwrap();
                renderer.draw(
                    &mut expected.as_mut(),
                    &mut mask,
                    &viewport,
                    &[full],
                    Color::BLACK,
                );
                let mismatch = pixels
                    .pixels()
                    .iter()
                    .zip(expected.pixels())
                    .position(|(a, b)| a != b);
                assert!(
                    mismatch.is_none(),
                    "incremental redraw left stale pixels: scale={scale}, origin={origin}, pixel={:?}",
                    mismatch.map(|i| (i % 96, i / 96))
                );
            }
        }
    }
}

/// The lazily rendered clip mask matches clearing and refilling the whole mask
/// for every rectangle, across fractional, overlapping, edge-crossing and
/// repeated rectangles.
#[test]
fn lazy_clip_masks_match_eagerly_cleared_masks() {
    let rectangles = [
        Rectangle::new(Point::new(10.0, 12.0), Size::new(50.0, 40.0)),
        Rectangle::new(Point::new(10.4, 12.6), Size::new(50.2, 39.7)),
        Rectangle::new(Point::new(10.4, 12.6), Size::new(50.2, 39.7)),
        Rectangle::new(Point::new(0.5, 0.5), Size::new(127.0, 3.5)),
        Rectangle::new(Point::new(-20.0, 100.3), Size::new(70.0, 60.0)),
        Rectangle::new(Point::new(90.7, -5.2), Size::new(60.6, 20.1)),
        Rectangle::new(Point::new(30.25, 30.75), Size::new(0.5, 0.5)),
        Rectangle::new(Point::new(0.0, 0.0), Size::new(128.0, 128.0)),
        Rectangle::new(Point::new(64.5, 64.5), Size::new(10.0, 10.0)),
        Rectangle::new(Point::new(2.49, 7.51), Size::new(99.02, 1.0)),
    ];
    let mut lazy_mask = tiny_skia::Mask::new(128, 128).unwrap();
    // Start from leftover contents, as a surface's mask holds the last frame's.
    lazy_mask.data_mut().fill(255);
    let mut clip = engine::ClipMask::new(&mut lazy_mask);

    for (step, &bounds) in
        rectangles.iter().chain(rectangles.iter().rev()).enumerate()
    {
        let mut expected = tiny_skia::Mask::new(128, 128).unwrap();
        expected.data_mut().fill(255);
        engine::adjust_clip_mask(&mut expected, bounds);

        clip.set(Rectangle::new(Point::ORIGIN, Size::new(1.0, 1.0)));
        clip.set(bounds);
        assert!(
            clip.get().data() == expected.data(),
            "clip mask differs at step {step} for {bounds:?}"
        );
    }
}

/// A small deterministic generator, so the comparisons below cover many
/// glyphs, backgrounds and masks without a random-number dependency.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32
    }

    fn byte(&mut self) -> u8 {
        // Favor the extremes that glyph masks and clip masks mostly hold.
        match self.next() % 4 {
            0 => 0,
            1 => 255,
            _ => self.next() as u8,
        }
    }

    fn premultiplied(&mut self) -> [u8; 4] {
        let alpha = self.byte();
        let channel = |value: u32| (value % (u32::from(alpha) + 1)) as u8;
        [
            channel(self.next()),
            channel(self.next()),
            channel(self.next()),
            alpha,
        ]
    }
}

/// Every 8-bit value survives the pipeline's float round trip, which lets the
/// glyph blitter skip pixels that blend to the unchanged destination.
#[test]
fn pipeline_store_rounds_every_byte_back_to_itself() {
    for value in 0..=255u8 {
        let float = f32::from(value) * (1.0 / 255.0);
        assert_eq!(
            (float.max(0.0).min(1.0) * 255.0).round_ties_even() as u8,
            value
        );
    }
}

/// The glyph blitter draws exactly what `draw_pixmap` draws: with and without
/// clip masks, on and off the edges of the target, over opaque, translucent
/// and transparent backgrounds.
#[test]
fn glyph_blits_match_draw_pixmap() {
    let mut random = Lcg(0x5eed);
    let (width, height) = (61, 47);

    for case in 0..3000 {
        let glyph_width = 1 + random.next() % 19;
        let glyph_height = 1 + random.next() % 23;
        let mut glyph =
            tiny_skia::Pixmap::new(glyph_width, glyph_height).unwrap();
        for pixel in glyph.data_mut().chunks_exact_mut(4) {
            pixel.copy_from_slice(&random.premultiplied());
        }

        let mut background = tiny_skia::Pixmap::new(width, height).unwrap();
        for pixel in background.data_mut().chunks_exact_mut(4) {
            pixel.copy_from_slice(&random.premultiplied());
        }

        let mask = (case % 2 == 1).then(|| {
            let mut mask = tiny_skia::Mask::new(width, height).unwrap();
            for value in mask.data_mut() {
                *value = random.byte();
            }
            mask
        });

        let x = (random.next() % (width + 30)) as i32 - 20;
        let y = (random.next() % (height + 30)) as i32 - 20;
        let opacity = if case % 7 == 0 { 0.5 } else { 1.0 };

        let mut expected = background.clone();
        expected.draw_pixmap(
            x,
            y,
            glyph.as_ref(),
            &tiny_skia::PixmapPaint {
                opacity,
                ..tiny_skia::PixmapPaint::default()
            },
            tiny_skia::Transform::identity(),
            mask.as_ref(),
        );

        let mut blitted = background.clone();
        crate::text::blit_glyph(
            &mut blitted.as_mut(),
            x,
            y,
            glyph.as_ref(),
            opacity,
            mask.as_ref(),
        );

        let mismatch = blitted
            .data()
            .chunks_exact(4)
            .zip(expected.data().chunks_exact(4))
            .position(|(a, b)| a != b);
        assert!(
            mismatch.is_none(),
            "case {case}: glyph {glyph_width}x{glyph_height} at ({x}, {y}) differs at pixel {:?}: background {:?}, glyph {:?}, mask {:?}, expected {:?}, blitted {:?}",
            mismatch.map(|i| (i as u32 % width, i as u32 / width)),
            mismatch.map(|i| &background.data()[i * 4..i * 4 + 4]),
            mismatch.map(|i| {
                let (px, py) = (
                    (i as u32 % width) as i32 - x,
                    (i as u32 / width) as i32 - y,
                );
                let at = (py as u32 * glyph_width + px as u32) as usize * 4;
                glyph.data()[at..at + 4].to_vec()
            }),
            mismatch.and_then(|i| mask.as_ref().map(|mask| mask.data()[i])),
            mismatch.map(|i| &expected.data()[i * 4..i * 4 + 4]),
            mismatch.map(|i| &blitted.data()[i * 4..i * 4 + 4]),
        );
    }
}

/// Screenshots are RGBA, unpremultiplied only by the renderer's own blending.
/// `Engine::draw_quad` skips the fill of a fully transparent background; that
/// fill must leave every pixel as it was, whatever the shape, position, scale
/// and clip mask.
#[test]
fn transparent_quad_fills_leave_pixels_unchanged() {
    let mut random = Lcg(0x7a11);
    let (width, height) = (53, 41);

    let mut covered = 0;

    for case in 0..2000 {
        let mut background = tiny_skia::Pixmap::new(width, height).unwrap();
        for pixel in background.data_mut().chunks_exact_mut(4) {
            pixel.copy_from_slice(&random.premultiplied());
        }

        let mask = (case % 2 == 1).then(|| {
            let mut mask = tiny_skia::Mask::new(width, height).unwrap();
            for value in mask.data_mut() {
                *value = random.byte();
            }
            mask
        });

        let mut fraction = || (random.next() % 1024) as f32 / 64.0;
        let bounds = Rectangle {
            x: fraction() * 3.0 - 8.0,
            y: fraction() * 2.0 - 8.0,
            width: 0.5 + fraction() * 3.0,
            height: 0.5 + fraction() * 2.0,
        };
        let radii =
            [fraction(), fraction(), fraction(), fraction()].map(|radius| {
                (radius / 2.0)
                    .min(bounds.width / 2.0)
                    .min(bounds.height / 2.0)
            });
        let scale = [1.0, 1.25, 1.5, 2.0][case % 4];
        let color = Color {
            a: 0.0,
            ..Color::from_rgb8(random.byte(), random.byte(), random.byte())
        };

        let fill = |color: Color| {
            let mut filled = background.clone();
            filled.fill_path(
                &engine::rounded_rectangle(bounds, radii),
                &tiny_skia::Paint {
                    shader: tiny_skia::Shader::SolidColor(engine::into_color(
                        color,
                    )),
                    anti_alias: true,
                    ..tiny_skia::Paint::default()
                },
                tiny_skia::FillRule::EvenOdd,
                tiny_skia::Transform::from_scale(scale, scale),
                mask.as_ref(),
            );
            filled
        };
        let filled = fill(color);
        // The same shape, opaque, must touch the pixmap for the case to count.
        if fill(Color { a: 1.0, ..color }).data() != background.data() {
            covered += 1;
        }

        assert!(
            filled.data() == background.data(),
            "case {case}: transparent fill of {bounds:?} (radii {radii:?}, scale {scale}) changed pixels"
        );
    }

    assert!(covered > 1500, "only {covered} shapes touched the pixmap");
}

#[test]
fn screenshots_are_rgba() {
    use crate::core::renderer::Headless as _;

    let mut renderer = Renderer::new(Font::default(), Pixels(16.0));
    renderer.reset(Rectangle::with_size(Size::new(4.0, 2.0)));
    renderer.fill_quad(
        renderer::Quad {
            bounds: Rectangle::new(Point::ORIGIN, Size::new(2.0, 2.0)),
            ..renderer::Quad::default()
        },
        Color::from_rgb8(200, 100, 50),
    );
    let pixels = renderer.screenshot(
        Size::new(4, 2),
        1.0,
        Color::from_rgba8(10, 20, 30, 1.0),
    );
    assert_eq!(pixels.len(), 4 * 2 * 4);
    assert_eq!(&pixels[0..4], &[200, 100, 50, 255]);
    assert_eq!(&pixels[8..12], &[10, 20, 30, 255]);
    assert_eq!(&pixels[16..20], &[200, 100, 50, 255]);
    assert_eq!(&pixels[28..32], &[10, 20, 30, 255]);
}

/// Screenshots reuse the previous screenshot's clip mask; each must still
/// match the screenshot of a fresh renderer.
#[test]
fn screenshots_reusing_a_clip_mask_match_fresh_ones() {
    use crate::core::renderer::Headless as _;

    let size = Size::new(120, 100);
    let viewport = Viewport::with_physical_size(size, 1.0);
    let background = Color::from_rgb8(10, 20, 30);
    let mut reused = Renderer::new(Font::default(), Pixels(16.0));

    for (origin, offset) in
        [(10.0, 12.0), (35.5, 3.25), (20.25, 0.0), (5.0, 9.5)]
    {
        scene(&mut reused, &viewport, origin, offset);
        let pixels = reused.screenshot(size, 1.0, background);

        let mut fresh = Renderer::new(Font::default(), Pixels(16.0));
        scene(&mut fresh, &viewport, origin, offset);
        assert!(
            pixels == fresh.screenshot(size, 1.0, background),
            "screenshot at origin {origin}, offset {offset} differs"
        );
    }
}

/// A text editor clipped to its own bounds never draws outside them, even
/// when the last visible line is taller than the space left for it.
#[test]
fn text_editors_stay_inside_their_clip_bounds() {
    use crate::core::text::highlighter::PlainText;
    use crate::core::text::{Editor as _, LineHeight, Renderer as _, Wrapping};

    let viewport = Viewport::with_physical_size(Size::new(96, 96), 1.0);
    let full = Rectangle::with_size(viewport.logical_size());
    let bounds = Rectangle {
        x: 8.0,
        y: 8.0,
        width: 80.0,
        height: 26.0,
    };

    let mut editor =
        graphics::text::Editor::with_text("MMMM\nMMMM\nMMMM\nMMMM");
    editor.update(
        bounds.size(),
        Font::default(),
        Pixels(16.0),
        LineHeight::Absolute(Pixels(20.0)),
        Wrapping::None,
        &mut PlainText,
    );

    let mut renderer = Renderer::new(Font::default(), Pixels(16.0));
    renderer.reset(full);
    renderer.fill_editor(&editor, bounds.position(), Color::WHITE, bounds);

    let mut pixels = tiny_skia::Pixmap::new(96, 96).unwrap();
    let mut mask = tiny_skia::Mask::new(96, 96).unwrap();
    renderer.draw(
        &mut pixels.as_mut(),
        &mut mask,
        &viewport,
        &[full],
        Color::BLACK,
    );

    let inside = |x: usize, y: usize| {
        (bounds.x as usize..(bounds.x + bounds.width) as usize).contains(&x)
            && (bounds.y as usize..(bounds.y + bounds.height) as usize)
                .contains(&y)
    };
    let background = pixels.pixel(0, 0).unwrap();
    let mut drawn_inside = false;
    for (index, pixel) in pixels.pixels().iter().enumerate() {
        let (x, y) = (index % 96, index / 96);
        if inside(x, y) {
            drawn_inside |= *pixel != background;
        } else {
            assert_eq!(
                *pixel, background,
                "editor drew outside its clip at ({x}, {y})"
            );
        }
    }
    assert!(drawn_inside, "the editor drew no text");
}

/// Raw text drawn after an editor uses its own clip, not the editor's: the
/// editor leaves the shared mask on its bounds, and raw text that crosses
/// the viewport edge reads the mask.
#[test]
fn raw_text_after_an_editor_uses_its_own_clip() {
    use crate::core::text::highlighter::PlainText;
    use crate::core::text::{Editor as _, LineHeight, Renderer as _, Wrapping};
    use crate::graphics::text::Renderer as _;
    use std::sync::Arc;

    let viewport = Viewport::with_physical_size(Size::new(96, 96), 1.0);
    let full = Rectangle::with_size(viewport.logical_size());
    let editor_bounds = Rectangle {
        x: 8.0,
        y: 8.0,
        width: 80.0,
        height: 26.0,
    };
    let mut editor = graphics::text::Editor::with_text("MMMM");
    editor.update(
        editor_bounds.size(),
        Font::default(),
        Pixels(16.0),
        LineHeight::Absolute(Pixels(20.0)),
        Wrapping::None,
        &mut PlainText,
    );

    // Wider than the viewport, so drawing it needs the clip mask.
    let buffer = {
        let mut fonts = graphics::text::font_system().write().unwrap();
        let fonts = fonts.raw();
        let mut buffer = cosmic_text::Buffer::new(
            fonts,
            cosmic_text::Metrics::new(16.0, 20.0),
        );
        buffer.set_size(fonts, Some(110.0), Some(20.0));
        buffer.set_text(
            fonts,
            "MMMMMMMM",
            &cosmic_text::Attrs::new(),
            cosmic_text::Shaping::Advanced,
            None,
        );
        buffer.shape_until_scroll(fonts, false);
        Arc::new(buffer)
    };
    let raw = graphics::text::Raw {
        buffer: Arc::downgrade(&buffer),
        position: Point::new(0.0, 50.0),
        color: Color::WHITE,
        clip_bounds: full,
    };

    let mut renderer = Renderer::new(Font::default(), Pixels(16.0));
    let mut mask = tiny_skia::Mask::new(96, 96).unwrap();

    let mut expected = tiny_skia::Pixmap::new(96, 96).unwrap();
    renderer.reset(full);
    renderer.fill_raw(raw.clone());
    renderer.draw(
        &mut expected.as_mut(),
        &mut mask,
        &viewport,
        &[full],
        Color::BLACK,
    );
    let background = expected.pixel(0, 0).unwrap();
    assert!(
        expected.pixels()[50 * 96..]
            .iter()
            .any(|p| *p != background),
        "the raw text drew nothing"
    );

    let mut actual = tiny_skia::Pixmap::new(96, 96).unwrap();
    renderer.reset(full);
    renderer.fill_editor(
        &editor,
        editor_bounds.position(),
        Color::WHITE,
        editor_bounds,
    );
    renderer.fill_raw(raw);
    renderer.draw(
        &mut actual.as_mut(),
        &mut mask,
        &viewport,
        &[full],
        Color::BLACK,
    );
    for y in 50..96 {
        for x in 0..96 {
            assert_eq!(
                actual.pixel(x, y),
                expected.pixel(x, y),
                "raw text after an editor differs at ({x}, {y})"
            );
        }
    }
}
