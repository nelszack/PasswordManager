# accesskit_unix 0.21.1

- `0001-add-license-files`: the MIT and Apache-2.0 texts from the
  [AccessKit repository](https://github.com/AccessKit/accesskit).
- `0002-port-to-zbus-6`: the adapter and its AT-SPI helpers use maintained
  `zbus` 6 rather than the abandoned standalone `zvariant`/`zbus_names` crates.
  Connection IO is driven by zbus's own runtime, so the manual executor-tick
  tasks (and the `Task` wrapper they needed) are gone; object-server insertion
  follows zbus 6's optional previous-interface return. `src/lib.rs` gains wire
  tests for the AT-SPI signatures and event-body serialization.
- `0003-watch-at-spi-is-enabled`: watch `org.a11y.Status.IsEnabled` instead of
  `ScreenReaderEnabled`. AT-SPI 2.62.1 exposes only `IsEnabled`; waiting for the
  removed property silently left the adapter inactive. `IsEnabled` also exists
  on older AT-SPI installations; it may start the adapter for assistive tools
  other than screen readers, which is appropriate for the accessibility bus.
- `0004-expose-root-parent`: the root accessible keeps the desktop address
  returned by the registry's `Embed` handshake and reports it as `Parent`. A
  null parent made Orca 51 reject the application's focus events as unknown to
  the desktop.
- `0005-survive-dbus-peer-errors`: D-Bus errors caused by the bus, the registry
  or an assistive technology no longer panic the adapter's thread (AccessKit#741,
  from `accesskit_unix` 0.22.1). Errors registering objects, emitting events and
  connecting to the registry are ignored and the event loop continues; only
  `InterfaceExists` and `MissingParameter`, which mean an adapter bug, still
  panic. As upstream, an error watching `IsEnabled` ends the loop quietly.
  Unit tests cover both classes.

`node scripts/validate.cjs` runs this crate's tests on Linux;
`scripts/test_gui_accessibility.py` exercises the real D-Bus/Orca interaction.
