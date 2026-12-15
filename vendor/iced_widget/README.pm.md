# Local Iced widget accessibility patch

Based on crates.io `iced_widget` 0.14.2, retaining its MIT license. Accessibility
operations are adapted from Daniel Hedlund's Iced fork, commit
`68c3226f8c13a247a5225aa788e35ccddbeeb5fe`:
https://github.com/dhedlund/iced/tree/68c3226f8c13a247a5225aa788e35ccddbeeb5fe

Widgets expose roles, names, values, states, and bounds through the patched core
operation visitor. Secure text inputs expose a protected password role and omit
their values. No rendering or pointer event implementation is replaced.

Local additions provide independent text-input names, stable input identities,
ordinary-input caret/selection metadata, selected button states, and semantic
menu options forwarded through the overlay. Protected inputs omit both text
contents and selection offsets.

The keyed column skips drawing children outside the viewport, as the plain
column already does upstream, so off-screen rows built ahead of a scroll are not
rendered.

## Pruned upstream code

Only the widgets the desktop app builds are kept: button, checkbox, column,
row, container, keyed column, lazy, pick list (with its menu overlay), rule,
scrollable, space, text, text editor, text input, and tooltip. The `iced`
crate re-exports this crate with a glob, so it names none of the removed
items. Removed: combo box, float, grid, mouse area, pane grid, pin, progress
bar, radio, responsive, rich text, sensor, slider (and the vertical slider
orientation fix), stack, table, themer, toggler, the deprecated lazy
`Component`, the alignment helpers (`center`, `right`, `bottom`, ...),
`opaque`, `hover`, the logo helper, and the feature-gated canvas, image, svg,
shader (`wgpu`), QR code, markdown and syntax highlighting code with their
optional dependencies. Those feature names stay in the manifest because the
`iced` manifest forwards to them; enabling one is a compile error. When a
removed widget is needed, restore it from the upstream 0.14.2 source along
with its helper and lib.rs export.
