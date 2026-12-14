use crate::core::{Color, Rectangle, Size};
use crate::graphics::compositor::{self, Information};
use crate::graphics::damage;
use crate::graphics::error::{self, Error};
use crate::graphics::{self, Shell, Viewport};
use crate::{Layer, Renderer, Settings};

use std::collections::VecDeque;
use std::num::NonZeroU32;

pub struct Compositor {
    context: softbuffer::Context<Box<dyn compositor::Display>>,
    settings: Settings,
}

pub struct Surface {
    window: softbuffer::Surface<
        Box<dyn compositor::Display>,
        Box<dyn compositor::Window>,
    >,
    clip_mask: tiny_skia::Mask,
    frames: VecDeque<Frame>,
    max_age: u8,
}

/// What a presented buffer holds: its background and the layers drawn over it.
///
/// The background is kept per buffer, not per surface. With buffer ages above
/// one, a buffer drawn before a background change (a theme switch) would
/// otherwise be diffed as if it already had the new background.
#[derive(Clone)]
struct Frame {
    background: Color,
    layers: Vec<Layer>,
}

impl crate::graphics::Compositor for Compositor {
    type Renderer = Renderer;
    type Surface = Surface;

    async fn with_backend(
        settings: graphics::Settings,
        display: impl compositor::Display,
        _compatible_window: impl compositor::Window,
        _shell: Shell,
        backend: Option<&str>,
    ) -> Result<Self, Error> {
        match backend {
            None | Some("tiny-skia") | Some("tiny_skia") => {
                Ok(new(settings.into(), display))
            }
            Some(backend) => Err(Error::GraphicsAdapterNotFound {
                backend: "tiny-skia",
                reason: error::Reason::DidNotMatch {
                    preferred_backend: backend.to_owned(),
                },
            }),
        }
    }

    fn create_renderer(&self) -> Self::Renderer {
        Renderer::new(
            self.settings.default_font,
            self.settings.default_text_size,
        )
    }

    fn create_surface<W: compositor::Window + Clone>(
        &mut self,
        window: W,
        width: u32,
        height: u32,
    ) -> Self::Surface {
        let window = softbuffer::Surface::new(
            &self.context,
            Box::new(window.clone()) as _,
        )
        .expect("Create softbuffer surface for window");

        let mut surface = Surface {
            window,
            clip_mask: tiny_skia::Mask::new(1, 1).expect("Create clip mask"),
            frames: VecDeque::new(),
            max_age: 0,
        };

        if width > 0 && height > 0 {
            self.configure_surface(&mut surface, width, height);
        }

        surface
    }

    fn configure_surface(
        &mut self,
        surface: &mut Self::Surface,
        width: u32,
        height: u32,
    ) {
        surface
            .window
            .resize(
                NonZeroU32::new(width).expect("Non-zero width"),
                NonZeroU32::new(height).expect("Non-zero height"),
            )
            .expect("Resize surface");

        surface.clip_mask =
            tiny_skia::Mask::new(width, height).expect("Create clip mask");
        surface.frames.clear();
    }

    fn information(&self) -> Information {
        Information {
            adapter: String::from("CPU"),
            backend: String::from("tiny-skia"),
        }
    }

    fn present(
        &mut self,
        renderer: &mut Self::Renderer,
        surface: &mut Self::Surface,
        viewport: &Viewport,
        background_color: Color,
        on_pre_present: impl FnOnce(),
    ) -> Result<(), compositor::SurfaceError> {
        present(
            renderer,
            surface,
            viewport,
            background_color,
            on_pre_present,
        )
    }

    fn screenshot(
        &mut self,
        renderer: &mut Self::Renderer,
        viewport: &Viewport,
        background_color: Color,
    ) -> Vec<u8> {
        screenshot(renderer, viewport, background_color)
    }
}

pub fn new(
    settings: Settings,
    display: impl compositor::Display,
) -> Compositor {
    #[allow(unsafe_code)]
    let context = softbuffer::Context::new(Box::new(display) as _)
        .expect("Create softbuffer context");

    Compositor { context, settings }
}

pub fn present(
    renderer: &mut Renderer,
    surface: &mut Surface,
    viewport: &Viewport,
    background_color: Color,
    on_pre_present: impl FnOnce(),
) -> Result<(), compositor::SurfaceError> {
    let physical_size = viewport.physical_size();

    let mut buffer = surface
        .window
        .buffer_mut()
        .map_err(|_| compositor::SurfaceError::Lost)?;

    let last_frame = {
        let age = buffer.age();

        surface.max_age = surface.max_age.max(age);
        surface.frames.truncate(surface.max_age as usize);

        if age > 0 {
            surface.frames.get(age as usize - 1)
        } else {
            None
        }
    };

    let damage = frame_damage(
        last_frame,
        renderer.layers(),
        background_color,
        viewport.logical_size(),
    );

    if damage.is_empty() {
        if let Some(last_frame) = last_frame {
            surface.frames.push_front(last_frame.clone());
        }
    } else {
        surface.frames.push_front(Frame {
            background: background_color,
            layers: renderer.layers().to_vec(),
        });

        let damage = damage::group(
            damage,
            Rectangle::with_size(viewport.logical_size()),
        );

        let mut pixels = tiny_skia::PixmapMut::from_bytes(
            bytemuck::cast_slice_mut(&mut buffer),
            physical_size.width,
            physical_size.height,
        )
        .expect("Create pixel map");

        renderer.draw(
            &mut pixels,
            &mut surface.clip_mask,
            viewport,
            &damage,
            background_color,
        );
    }

    on_pre_present();
    buffer.present().map_err(|_| compositor::SurfaceError::Lost)
}

/// The regions to repaint so that a buffer holding `last_frame` shows
/// `layers` over `background`. A buffer of unknown contents, or one with a
/// different background, is repainted in full.
fn frame_damage(
    last_frame: Option<&Frame>,
    layers: &[Layer],
    background: Color,
    logical_size: Size,
) -> Vec<Rectangle> {
    last_frame
        .and_then(|last_frame| {
            (last_frame.background == background).then(|| {
                damage::diff(
                    &last_frame.layers,
                    layers,
                    |layer| vec![layer.bounds],
                    Layer::damage,
                )
            })
        })
        .unwrap_or_else(|| vec![Rectangle::with_size(logical_size)])
}

pub fn screenshot(
    renderer: &mut Renderer,
    viewport: &Viewport,
    background_color: Color,
) -> Vec<u8> {
    let size = viewport.physical_size();

    // Rendered straight into the returned buffer (tiny-skia pixmaps are plain
    // bytes), then converted in place, instead of copying a second full-size
    // buffer.
    let mut rgba: Vec<u8> =
        vec![0; size.width as usize * size.height as usize * 4];

    // `Renderer::draw` treats the mask's contents as unknown, so the previous
    // screenshot's mask can be reused instead of allocating and zeroing one.
    let mut clip_mask = renderer
        .screenshot_mask
        .take()
        .filter(|mask| {
            mask.width() == size.width && mask.height() == size.height
        })
        .unwrap_or_else(|| {
            tiny_skia::Mask::new(size.width, size.height)
                .expect("Create clip mask")
        });

    renderer.draw(
        &mut tiny_skia::PixmapMut::from_bytes(
            &mut rgba,
            size.width,
            size.height,
        )
        .expect("Create offscreen pixel map"),
        &mut clip_mask,
        viewport,
        &[Rectangle::with_size(Size::new(
            size.width as f32,
            size.height as f32,
        ))],
        background_color,
    );

    renderer.screenshot_mask = Some(clip_mask);

    // Pixels hold premultiplied BGRA (`0xAARRGGBB`); screenshots are RGBA.
    for pixel in rgba.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }

    rgba
}

#[cfg(test)]
mod tests {
    use super::{Frame, frame_damage};
    use crate::core::{Color, Rectangle, Size};

    const SIZE: Size = Size::new(320.0, 240.0);

    #[test]
    fn unchanged_frame_over_same_background_needs_no_repaint() {
        let previous = Frame {
            background: Color::WHITE,
            layers: Vec::new(),
        };
        assert!(
            frame_damage(Some(&previous), &[], Color::WHITE, SIZE).is_empty()
        );
    }

    #[test]
    fn buffer_with_an_older_background_is_repainted_in_full() {
        // Triple buffering after a theme switch: the buffer being reused was
        // last drawn with the dark background even though the newest frame
        // already uses the light one.
        let reused = Frame {
            background: Color::BLACK,
            layers: Vec::new(),
        };
        assert_eq!(
            frame_damage(Some(&reused), &[], Color::WHITE, SIZE),
            vec![Rectangle::with_size(SIZE)]
        );
    }

    #[test]
    fn buffer_of_unknown_age_is_repainted_in_full() {
        assert_eq!(
            frame_damage(None, &[], Color::WHITE, SIZE),
            vec![Rectangle::with_size(SIZE)]
        );
    }
}
