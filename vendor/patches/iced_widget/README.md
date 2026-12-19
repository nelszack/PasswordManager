# iced_widget 0.14.2

- `0001-add-license-file`: Iced's MIT license.
- `0002-keyed-column-skips-offscreen-children`: the keyed column skips drawing
  children outside the viewport, as the plain column already does upstream, so
  off-screen list rows built ahead of a scroll are not rendered.
- `0003-accessibility`: widgets expose roles, names, values, states and bounds
  through the core accessibility operation (adapted from Daniel Hedlund's fork,
  commit [`68c3226`](https://github.com/dhedlund/iced/tree/68c3226f8c13a247a5225aa788e35ccddbeeb5fe)).
  Secure text inputs expose a protected password role and omit their values and
  selection offsets. Local additions: independent text-input names, stable input
  identities, caret/selection metadata for ordinary inputs, selected button
  states, and menu options forwarded through the pick-list overlay. No rendering
  or pointer handling is replaced.
