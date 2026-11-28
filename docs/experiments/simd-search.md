# SIMD search experiment

Branch: `experiment/simd-search`, based on `refactor/review-optimizations`.
This report records the first experiment through `001c0eb`. The branch now also
contains the follow-up described in [notes-search.md](notes-search.md).

The reference implementation and benchmark harness are committed at `18a68f5`.
The candidate replaces per-field `str::contains` with a borrowed
`memchr::memmem::Finder` prepared once for each normalized filter. The desktop
candidate similarly prepares one finder when its query cache is rebuilt.
Normalization, optional-field behavior, field boundaries, caching, ordering,
and secret-field exclusion are unchanged.

## Workloads

All data is synthetic. Vault sizes are 100, 1,000, and 10,000 items, with
Unicode names, usernames, URLs, public and private custom fields, and notes.
Each case uses 15 samples, targeting 20 ms per sample (the existing harness
caps each sample at 1,000 operations). Fixture setup is outside the timer;
result destruction is included. No production vault, network, or KDF is used.

- `search`: real core filtering and result allocation, with a warm metadata
  cache. Cases cover a name hit, name miss, general query hit/miss, single-byte
  query, Unicode normalization, and explicit notes filtering. `cold_name`
  includes building the metadata cache; fixture cloning is outside the timer.
- `management`: the same filters through the real `management_list` path,
  including sorting and summary construction.
- `substring`: normalized desktop-shaped fields comparing standard substring
  search, `memmem::find` on each field, and a reused `Finder`. This isolates
  matching and is not a measurement of desktop redraw or keystroke latency.

The existing lowercasing and zeroization of notes remain in the measured core
path. The candidate combines SIMD-capable matching with amortized query preparation;
this experiment does not isolate the contribution of vector instructions alone.
Do not interpret byte-search throughput as an equivalent reduction in
unlock time, UI latency, or whole-application runtime.

## Paired confirmation

The initial comparison used separate binaries and showed inconsistent results
for some 10,000-item cases. The confirmation keeps the original standard-library
search implementation in `src/vault/query_scalar_reference.rs`, compiled only
for tests, alongside the candidate. It verifies identical ordered IDs and full
management-list output, then benchmarks the same vault allocation with warmed
metadata in reference/candidate/candidate/reference (ABBA) order.

Each implementation gets two rounds of 15 samples per case. Reported paired
medians pool the 30 per-sample mean times; individual rounds remain in the raw
records. Both algorithms still use all the same normalization, sorting, and
summary code. `scalar` in the test helper name denotes the original
standard-library path; it does not imply that Rust's standard library or the
compiler never uses vector instructions.

## Reproduction

Run from the reference commit or candidate commit `001c0eb`, on the same machine,
with no competing builds or benchmarks:

```sh
PM_BENCH_SIZES=100,1000,10000 \
PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=20 \
PM_BENCH_OUTPUT=/tmp/pm-simd-results.jsonl \
cargo test --locked --release --no-default-features --lib \
  simd_search_benchmarks -- --ignored --nocapture --test-threads=1
```

For the paired confirmation on the candidate, use the same environment variables
and replace the test filter with `simd_search_paired_benchmarks`. The paired test
covers warm scans and whole-list operations; the first test also measures cold
cache construction and the three standalone substring strategies.

Choose a fresh output file per run: `PM_BENCH_OUTPUT` appends JSON lines.
For this run the build and benchmark were offloaded using
`/home/nelszack/.agents/skills/windows-test-offload/scripts/offload.py`.
Raw logs, machine metadata, and comparison artifacts are retained locally in
`test-results/simd-search/` (ignored by git).

## Results

The benchmark machine is an Intel Core i7-1255U with AVX2, running WSL Linux
6.18.58.1 and Rust 1.100.0. Both versions use the standard release profile,
including thin LTO, and the same locked `memchr` 2.7.6 dependency. No
`target-cpu=native` flags are added.

The reused finder is worth keeping as an experiment for general search. It is
not a universal speedup. At 100 and 1,000 items, name and general-query scans
used roughly 24–37% less time in the paired run. At 10,000 items, general-query
scans used 17–24% less time and the complete management-list path used 17–19%
less time. Explicit notes searches gained little, and a few cases regressed.

Paired results at **10,000 items** (microseconds; negative changes mean faster):

| Case | Original scan | Finder scan | Scan change | Full-list change |
| --- | ---: | ---: | ---: | ---: |
| Name hit | 463.5 | 414.9 | -10.5% | -9.5% |
| Name miss | 446.9 | 500.1 | +11.9% | +0.5% |
| General query hit | 2261.7 | 1720.0 | -24.0% | -17.1% |
| General query miss | 2105.9 | 1742.8 | -17.2% | -19.4% |
| Single-character query | 320.9 | 262.9 | -18.1% | -4.2% |
| Unicode name | 370.0 | 315.8 | -14.7% | -11.5% |
| Explicit notes | 1318.3 | 1323.4 | +0.4% | -0.7% |

The 10,000-item name-miss scan is noisy: the two reference round medians were
445 and 448 µs, while the candidate rounds were 525 and 442 µs. Its full-list
result was essentially unchanged. The 1,000-item notes-only scan was 14% slower;
the matching full-list measurement was 6% faster, illustrating why these data
do not establish a uniform gain. Preserve these regressions in any follow-up
comparison rather than reporting only the fastest cases.

Standalone 10,000-item field scans in the candidate binary:

| Query | `contains` | `memmem::find` per field | Reused finder |
| --- | ---: | ---: | ---: |
| Name hit | 615 µs | 496 µs | 360 µs |
| Missing query | 598 µs | 498 µs | 236 µs |
| Single character | 53 µs | 67 µs | 42 µs |
| Unicode prefix | 71 µs | 64 µs | 71 µs |

The cold-name workload in the initial separate runs changed from 4.39 ms to
4.25 ms at 10,000 items, a small difference without paired confirmation. These
results do not establish a meaningful benefit to cache construction. The
desktop candidate uses the same reused-finder strategy, but native desktop
latency was not measured. Android/ARM performance was not measured.

All 42 paired comparisons and both individual round medians are saved in
[simd-search-results.json](simd-search-results.json). Raw logs retain every
per-sample mean under `test-results/simd-search/`. Further performance claims
need additional runs and machines; no statistical significance is claimed.

## Validation

- Linux: `node scripts/validate.cjs rust` passed, including functional tests,
  vendored component tests, generated-contract checks, formatting, dependency
  boundaries, and Clippy with warnings denied.
- Windows: `cargo test --locked --all-features search -- --test-threads=1`
  passed: 13 search tests; the two opt-in benchmarks were ignored.
- The paired release benchmark passed all ordered-ID and full-output equality
  checks before measuring the 21 workload/size combinations.
- Native desktop latency and Android/ARM benchmarks were not run.
