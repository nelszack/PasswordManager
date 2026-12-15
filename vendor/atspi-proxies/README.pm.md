# Local zbus 6 port

Based on crates.io `atspi-proxies` 0.13.0, retaining its upstream license files.

Generated proxies use zbus 6 and infallible destination/path builders. Interface names and method/property signatures are unchanged.

This patch removes the abandoned standalone `zvariant`/`zbus_names` implementation dependencies; it does not suppress advisories. These path sources are maintained locally and are not covered by registry advisory matching. Review upstream changes when upgrading. The DBus codec/transport and XML parser remain registry dependencies covered by `cargo audit --deny warnings`.

The stale upstream `Cargo.toml.orig` was removed; Cargo uses the maintained
manifest above.

## Local pruning

Only `bus::{BusProxy, StatusProxy}` and `socket::SocketProxy` are used by the
native adapter. The unused client proxies, their `ProxyExt` conversion helper,
and the unreferenced `result.rs` module were removed. The resolved registry
`atspi` crate only re-exports this crate; `accesskit_winit` calls the Unix
adapter, which only uses the retained proxies. The role-name test from the
removed Accessible client now lives with `atspi-common::Role`.

These are outgoing client helpers. The AT-SPI service interfaces exposed to
screen readers remain in `accesskit_unix/src/atspi/interfaces/`, unchanged.
