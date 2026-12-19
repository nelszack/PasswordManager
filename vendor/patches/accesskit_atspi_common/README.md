# accesskit_atspi_common 0.18.1

- `0001-add-license-files`: the MIT and Apache-2.0 texts from the
  [AccessKit repository](https://github.com/AccessKit/accesskit); the published
  crate does not include them.
- `0002-port-to-zbus-6`: action signatures and rectangle conversions use zbus 6
  wire types and derives instead of the abandoned standalone `zvariant`.
  Accessibility translation and geometry are unchanged.

Drop `0002` once the AccessKit release that `accesskit_winit` pins uses zbus 6.
