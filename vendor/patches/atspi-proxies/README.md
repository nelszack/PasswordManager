# atspi-proxies 0.13.0

- `0001-port-to-zbus-6`: the generated proxies use zbus 6, whose
  destination/path builders are infallible. Interface names and method/property
  signatures are unchanged.

The adapter uses only `bus::{BusProxy, StatusProxy}` and `socket::SocketProxy`;
the other client proxies are ported too so the crate stays upstream-shaped.
The AT-SPI service interfaces exposed to screen readers live in
`accesskit_unix/src/atspi/interfaces/`.
