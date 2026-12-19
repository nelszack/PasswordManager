# Patched dependencies

The root `Cargo.toml` replaces a few crates.io crates through `[patch.crates-io]`
with the trees in this directory. Each of those trees is **generated**: a pinned
crates.io release plus a short series of functional patches. Do not edit them by
hand without recording the edit as a patch (below).

| Path | What it is |
|---|---|
| `upstream.toml` | The crates.io release (version and `.crate` SHA-256) behind each generated tree |
| `patches/<crate>/NNNN-*.patch` | The changes, applied in file-name order |
| `patches/<crate>/README.md` | Why each patch exists and when it can be dropped |
| `<crate>/` | Generated: upstream release + patches, checked in so builds need no extra step |
| `fontdb-compat/` | Not generated: a local re-export crate ([its README](fontdb-compat/README.md)) |
| `rustfmt.toml` | Turns rustfmt off below `vendor/`, so `cargo fmt` keeps upstream formatting |

Patches carry only functional changes: accessibility, renderer fixes and speed,
the zbus 6 port of the AT-SPI crates, the Crossfont titlebar backend, the lazy
font fallback hook, and the upstream license files the published crates omit.
Unused upstream code (widgets, themes, Wasm paths) is left in place; the linker
drops it from the binary.

## Workflow

`scripts/vendor_crates.py` (Python 3.12+ and Git) does everything:

```bash
python3 scripts/vendor_crates.py check            # trees == upstream + patches: contents, symlinks and
                                                 # (on POSIX) executable bits; validate runs this
python3 scripts/vendor_crates.py sync [CRATE...]  # regenerate the trees
python3 scripts/vendor_crates.py record CRATE NAME
python3 scripts/vendor_crates.py audit            # RustSec scan of the upstream releases
```

It downloads each `.crate` from `static.crates.io` (or reuses Cargo's download
cache), checks its SHA-256 against `upstream.toml`, unpacks it, converts CRLF
line endings to LF (the repository's checkout setting) and drops the packaged
`Cargo.lock`, then applies the patches with `git apply`.

- **Change a patched crate:** edit `vendor/<crate>/`, build and test, then
  `record <crate> <short-name>` writes the difference as the next patch and
  re-checks. Describe it in `patches/<crate>/README.md`. To amend an existing
  patch instead, edit it (or record and fold the new one in), then `sync`.
- **Upgrade a crate:** set the new version and checksum in `upstream.toml`
  (the checksum is the `cksum` field of the crate's line in the crates.io index,
  or `sha256sum` of the downloaded `.crate`), run `sync`, and fix any patch that
  no longer applies, or drop it once upstream has the change. If a dependency
  update moves the graph past a pinned version, Cargo silently builds the
  unpatched registry crate and writes `[[patch.unused]]` to `Cargo.lock`;
  `node scripts/validate.cjs` fails on that.
- **Add a crate:** add its `upstream.toml` entry and `[patch.crates-io]` line,
  `sync` it, make the change, and `record` it.

## Advisories

`cargo audit` reads `Cargo.lock`, where Cargo lists patched crates as path
packages without a registry source, so RustSec advisories for them would never
match. `vendor_crates.py audit` writes a lockfile naming the upstream releases
from `upstream.toml` and runs `cargo audit` on it; the Security workflow runs it
next to the normal audit, with the same `.cargo/audit.toml` exceptions. An
advisory against an upstream release applies to the patched tree too unless a
patch demonstrably fixes it: upgrade, or document why it does not apply.
