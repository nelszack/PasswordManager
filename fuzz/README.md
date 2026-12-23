# Security fuzzing

The targets exercise the production Rust library without running a server or
reading personal vaults. Cargo's `fuzzing` feature exposes parser-only helpers;
normal builds do not include those helpers.

These parser targets also exercise shared formats consumed by Android, but they
do not run JNI, Android widgets, Keystore, autofill, or the credential provider.
Use the [Android verification guide](../android/README.md#verification) for those
boundaries; mobile tests use synthetic vaults separately from fuzz corpora.

Clone the source repository before running these commands; release archives
contain this guide but not the developer fuzz harness.

Use a native C/C++ build toolchain, install the CI-pinned nightly Rust and
`cargo-fuzz`, then run from the repository root. The harness is a member of the
root workspace and shares its `Cargo.lock`, so it fuzzes the same dependency
versions that ship. `cargo fuzz` builds in release mode, which would inherit the
shipped release profile; the two exports below keep symbols for sanitizer stack
traces and skip LTO, as the fuzz workflow does. The pin avoids a
[compiler regression in async-drop analysis](https://github.com/rust-lang/rust/issues/165263)
that prevents dependencies from compiling on nightly-2026-11-01. Keep the
workflow and these commands aligned when updating the toolchain.

```bash
rustup toolchain install nightly-2026-10-31 --profile minimal
cargo install cargo-fuzz --locked
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_LTO=off
mkdir -p fuzz/corpus/encrypted_headers fuzz/corpus/native_messages fuzz/corpus/imports \
  fuzz/corpus/attachment_blobs
cp fuzz/seeds/encrypted_headers/* fuzz/corpus/encrypted_headers/
cp fuzz/seeds/native_messages/* fuzz/corpus/native_messages/
cp fuzz/seeds/imports/* fuzz/corpus/imports/
cp fuzz/seeds/attachment_blobs/* fuzz/corpus/attachment_blobs/
cargo +nightly-2026-10-31 fuzz run encrypted_headers -- -max_total_time=600 -max_len=65536
cargo +nightly-2026-10-31 fuzz run native_messages -- -max_total_time=600 -max_len=65536
cargo +nightly-2026-10-31 fuzz run imports -- -max_total_time=600 -max_len=65536
cargo +nightly-2026-10-31 fuzz run attachment_blobs -- -max_total_time=600 -max_len=65536
```

- `encrypted_headers` validates arbitrary headers and decrypts using cached
  synthetic keys. It also encrypts each input, checks its round trip, and rejects
  a mutated ciphertext or authenticated header. It never runs Argon2 against
  attacker-chosen parameters, so KDF resource-limit tests remain in the Rust suite.
- `native_messages` parses native-message framing, validates JSON requests into
  commands without delivering them, and parses versioned MessagePack request
  envelopes and typed responses. Configuration-loading unlock/copy adapters stop
  after wire validation. Inputs contain no live authentication material.
- `imports` runs the CSV and portable JSON parsers on UTF-8 inputs and drops their
  secret-bearing records after parsing.
- `attachment_blobs` opens arbitrary bytes as an attachment blob (never
  authentic), seals each input as one and checks its round trip and that a
  flipped bit is refused, and decodes inputs as storage records whose
  attachments reference blobs. It touches no files.

The security-fuzz workflow runs bounded checks on relevant pull requests and
pushes to `main` (60 seconds per target), plus longer weekly or manually triggered
sessions (600 seconds per target). The targets share a dependency cache populated
on `main`, which pull requests can restore.
Corpus caches are separate for each target and successful runs save newly
discovered inputs under fresh keys. Pull requests can restore main's corpora
and retain their own discoveries in GitHub's isolated PR cache scope.
Crash artifacts are uploaded on failure.
Fuzzer findings fail CI; timeout completion is normal.
Sanitizers and coverage instrumentation require nightly Rust. Stable builds can
run a basic parser smoke check without coverage guidance:

```bash
cargo run --manifest-path fuzz/Cargo.toml --locked --bin imports -- fuzz/seeds/imports -runs=200
```

Use only synthetic credentials. Do not commit discovered corpus entries or crash
artifacts without checking that they contain no real secrets. Runtime corpora,
artifacts, and build outputs are ignored by Git. Reproduce a finding with:

```bash
cargo +nightly-2026-10-31 fuzz run imports fuzz/artifacts/imports/crash-EXAMPLE
```

Minimize the input, fix the parser, and add a focused regression test before
promoting a sanitized input into the tracked `fuzz/seeds` directory.

The harness uses [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and libFuzzer.
