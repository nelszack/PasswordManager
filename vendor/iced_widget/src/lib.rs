//! Use the built-in widgets or create your own.
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/iced-rs/iced/9ab6923e943f784985e9ef9ca28b10278297225d/docs/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// This local copy carries only the widgets the application uses; see
// README.pm.md. Upstream's feature-gated widgets were pruned with the rest.
#[cfg(any(
    feature = "canvas",
    feature = "highlighter",
    feature = "image",
    feature = "markdown",
    feature = "qr_code",
    feature = "svg",
    feature = "wgpu"
))]
compile_error!(
    "the local iced_widget copy omits the canvas, highlighter, image, \
    markdown, qr_code, svg and wgpu widgets; see vendor/iced_widget/README.pm.md"
);
pub use iced_renderer as renderer;
pub use iced_renderer::core;
pub use iced_renderer::graphics;

pub use core::widget::Id;

mod action;
mod column;

pub mod button;
pub mod checkbox;
pub mod container;
pub mod keyed;
pub mod overlay;
pub mod pick_list;
pub mod row;
pub mod rule;
pub mod scrollable;
pub mod space;
pub mod text;
pub mod text_editor;
pub mod text_input;
pub mod tooltip;

mod helpers;

pub use helpers::*;

#[cfg(feature = "lazy")]
mod lazy;

#[cfg(feature = "lazy")]
pub use crate::lazy::helpers::*;

#[doc(no_inline)]
pub use button::Button;
#[doc(no_inline)]
pub use checkbox::Checkbox;
#[doc(no_inline)]
pub use column::Column;
#[doc(no_inline)]
pub use container::Container;
#[doc(no_inline)]
pub use pick_list::PickList;
#[doc(no_inline)]
pub use row::Row;
#[doc(no_inline)]
pub use rule::Rule;
#[doc(no_inline)]
pub use scrollable::Scrollable;
#[doc(no_inline)]
pub use space::Space;
#[doc(no_inline)]
pub use text::Text;
#[doc(no_inline)]
pub use text_editor::TextEditor;
#[doc(no_inline)]
pub use text_input::TextInput;
#[doc(no_inline)]
pub use tooltip::Tooltip;

pub use crate::core::theme::{self, Theme};
pub use action::Action;
pub use renderer::Renderer;
