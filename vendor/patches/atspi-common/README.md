# atspi-common 0.13.0

- `0001-port-to-zbus-6`: wire and name imports and derives use zbus 6 instead
  of the abandoned standalone `zvariant`/`zbus_names` crates; zbus 6's unified
  error type has one conversion; message builders and unchecked-body decoding
  use the new APIs. Protocol roles, fields, signatures and custom serialization
  are unchanged. The patch also carries two upstream fixes that touch the same
  code:
  - `zbus-lockstep` is a dev-dependency (odilia-app/atspi#377): the XML contract
    checks run only under `cfg(test)`, so the proc macro, `zbus_xml` and the XML
    files stay out of application builds. The tests use crates.io
    `zbus-lockstep` 0.8, which is on zbus 6.
  - Null object references (odilia-app/atspi#383): the `/org/a11y/atspi/null`
    path becomes `ObjectRef::Null` in the public constructors and the
    `Variant`/`OwnedVariant` conversions, as it already did in `Deserialize`.
    A `("", <non-null path>)` pair from a bus peer is a deserialization error
    instead of an `assert!` panic. Message-header conversions and
    `EventProperties::object_ref` keep the real sender on the null path.

  The Qt-style event tests build their messages from the body's fields, as Qt
  sends them, rather than from a one-element tuple: zbus 6.6 and later tell a
  body of one structure from a body of its fields.

The crate is a workspace member so its dev-dependencies are locked;
`node scripts/validate.cjs` runs its tests on Linux. Drop the patch when an
atspi release on zbus 6 is usable by `accesskit_unix`.
