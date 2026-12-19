# iced_core 0.14.0

- `0001-add-license-file`: Iced's MIT license, which the published crate omits.
- `0002-accessibility-operations`: `Operation::accessible` and semantic
  role/state/value types, adapted from Daniel Hedlund's Iced fork, commit
  [`68c3226`](https://github.com/dhedlund/iced/tree/68c3226f8c13a247a5225aa788e35ccddbeeb5fe).
  The application additionally distinguishes protected password inputs. No
  AccessKit dependency enters this crate; see `iced_winit` for the platform
  bridge.
