# Local zbus 6 port

Based on crates.io `atspi-common` 0.13.0, retaining its upstream license files.

Protocol roles, fields, signatures, and custom serialization are unchanged. Wire/name imports and derives use zbus 6; its unified error type has one conversion. Message builders and unchecked-body decoding use their new APIs.

This patch removes the abandoned standalone `zvariant`/`zbus_names` implementation dependencies; it does not suppress advisories. These path sources are maintained locally and are not covered by registry advisory matching. Review upstream changes when upgrading. The DBus codec/transport and XML parser remain registry dependencies covered by `cargo audit --deny warnings`.

The GetTextSelections XML check validates the return signature: the protocol declares selections as an out parameter. Unit tests retain the upstream event, state, object-reference, serialization, and XML checks. The Qt-style event tests build their messages from the body's fields, as Qt sends them, rather than from a one-element tuple: zbus 6.6 and later tell a body of one structure from a body of its fields.

## Upstream fixes carried forward

- `zbus-lockstep` is a dev-dependency (odilia-app/atspi#377): the XML contract
  checks run only under `cfg(test)`, so the proc macro, `zbus_xml` and the XML
  files stay out of application builds. The tests use crates.io
  `zbus-lockstep` 0.8, which is itself on zbus 6, rather than a local copy.
- Null object references (odilia-app/atspi#383): the `/org/a11y/atspi/null`
  path becomes `ObjectRef::Null` in the public constructors and the
  `Variant`/`OwnedVariant` conversions, as it already did in `Deserialize`.
  A `("", <non-null path>)` pair from a bus peer is now a deserialization
  error instead of an `assert!` panic. Message-header conversions and
  `EventProperties::object_ref` keep the real sender on the null path.

## Local pruning

Unused `xml/schemas/` files (the W3C XML schema, D-Bus schema, and type
reference) and the stale `Cargo.toml.orig` were removed. Both registry lockstep
implementations skip directories; no build, test, or repository tool reads
those schema files. All top-level interface XML and their contract tests remain.

The six property-access methods shared by event wrapper enums are generated
from one variant list per enum. Expansion retains the same static matches,
variant order, and delegated calls; event definitions, parsing, and serializers
are unchanged. The Accessible proxy's role-name test was moved beside `Role`.
