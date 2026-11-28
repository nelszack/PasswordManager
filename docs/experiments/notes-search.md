# Reducing work in notes searches

The next experiments are recorded in [list-pipeline.md](list-pipeline.md).

This follow-up compares against SIMD search at `001c0eb`, on
`experiment/simd-search`. The earlier experiment is recorded in
[simd-search.md](simd-search.md).

## Changes

- Apply name, username, and URL constraints before evaluating a general query.
  An item that fails an independent constraint needs no notes search.
- Search cached public custom fields before notes. A public-field match needs
  no temporary lowercase notes buffer.
- For ASCII notes, use `memchr2_iter` to find the first needle byte in either
  ASCII case, then compare candidate slices with `eq_ignore_ascii_case`.
  This reads the existing secret text without allocating or retaining a copy.
- After eight candidate comparisons, use the previous normalized finder path.
  This keeps repeated-prefix inputs within linear worst-case time, rather than
  scanning an unbounded number of long overlapping candidates.
- Non-ASCII notes use whole-string Unicode lowercasing, preserving expansions
  and contextual mappings. Any temporary normalized buffer is still zeroized.

The normalized query is prepared once as before. The optimization changes only
how often and how notes are scanned; cached metadata, secret-field exclusions,
and output ordering follow the existing policies.

## Method

The prior SIMD implementation is frozen in
`src/vault/query_finder_reference.rs`, compiled only for tests. The paired
benchmark checks identical ordered IDs and full list output, then runs both
versions against the same warmed vault allocation in ABBA order.

Each implementation has two rounds of 15 samples. Reported medians pool the 30
per-sample mean times. Fixtures are outside timings; result destruction is
included. The full-list measurements include filtering, sorting, and summary
construction. This experiment combines the three work-avoidance changes above;
it does not separately attribute the gain to each one.

The nine cases cover name hit/miss, general query hit/miss, a single-character
query, Unicode name search, explicit notes, a public custom-field match, and a
combined name constraint plus general query. Vaults contain 100, 1,000, and
10,000 items with synthetic ASCII notes. Unicode notes and repeated-prefix
fallback behavior are checked for functional equivalence, but their runtime
was not separately benchmarked.

Run on the same machine without competing workloads:

```sh
PM_BENCH_SIZES=100,1000,10000 \
PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=20 \
PM_BENCH_OUTPUT=/tmp/pm-notes-results.jsonl \
cargo test --locked --release --no-default-features --lib \
  notes_search_paired_benchmarks -- --ignored --nocapture --test-threads=1
```

Choose a fresh output file; the harness appends JSON lines. The machine is the
same Intel i7-1255U / WSL Linux / Rust 1.100.0 system used for the first
experiment, with the repository release profile and no native CPU flags.

## Results

The changes are worth retaining on the experiment branch. In an independent
10,000-item repeat using the same executable after validation had finished,
the complete management-list operation used 20–27% less time for general
queries, 24% less for explicit notes, 18% less for a public custom-field match,
and 78% less for a selective name constraint combined with a general query.
These gains are additional to the preceding SIMD experiment. The initial run
showed 9–21%, 23%, 14%, and 77% reductions, respectively.

Initial paired results at **10,000 items** (milliseconds; negative changes mean
faster):

| Case | Previous full list | Current full list | Change |
| --- | ---: | ---: | ---: |
| Name hit | 0.374 | 0.375 | +0.3% |
| Name miss | 0.373 | 0.476 | +27.7% |
| General query hit | 1.938 | 1.756 | -9.4% |
| General query miss | 1.769 | 1.405 | -20.6% |
| Single-character query | 2.991 | 3.019 | +0.9% |
| Unicode name | 3.929 | 3.989 | +1.5% |
| Explicit notes | 1.265 | 0.979 | -22.6% |
| Public custom field | 5.287 | 4.535 | -14.2% |
| Combined name + query | 1.700 | 0.385 | -77.4% |

For 100 and 1,000 items, general-query full-list time fell by 24–36%, notes by
31–34%, public custom-field matches by 19–20%, and combined constraints by
81–83%. Simple name, single-character, and Unicode-name cases were mostly
unchanged. Gains depend on notes being ASCII and on which predicates match.

The first 10,000-item name-miss full-list case regressed 28%, while its isolated
scan regressed only 3.5%. The candidate's full-list round medians were 417 and
529 µs versus 371 and 386 µs for the prior version. The regression did not
repeat: after all builds and checks finished, the same executable measured
286 µs for the prior version versus 280 µs for the candidate (2% less time).
Both results are retained. Absolute timings varied between runs, so prefer
within-run paired comparisons and treat small differences as inconclusive.

Repeat at **10,000 items**, same executable, with no concurrent validation:

| Case | Previous full list | Current full list | Change |
| --- | ---: | ---: | ---: |
| Name hit | 0.286 | 0.285 | -0.4% |
| Name miss | 0.286 | 0.281 | -2.0% |
| General query hit | 1.703 | 1.361 | -20.1% |
| General query miss | 1.457 | 1.062 | -27.1% |
| Single-character query | 2.715 | 2.758 | +1.6% |
| Unicode name | 2.781 | 2.778 | -0.1% |
| Explicit notes | 1.170 | 0.885 | -24.3% |
| Public custom field | 4.073 | 3.340 | -18.0% |
| Combined name + query | 1.483 | 0.325 | -78.1% |

All 54 initial comparisons, 18 repeat comparisons, and both rounds are recorded in
[notes-search-results.json](notes-search-results.json). Raw per-sample data and
logs are retained locally under `test-results/simd-search/notes-*`.
The notes corpus is synthetic and ASCII; native UI latency, Unicode-note
performance, and Android/ARM performance were not measured. No statistical
significance or universal speedup is claimed.

## Validation

- Linux: `node scripts/validate.cjs rust` passed, including all functional
  tests, generated-contract checks, formatting, dependency boundaries, and
  Clippy with warnings denied.
- Windows: `cargo test --locked --all-features search -- --test-threads=1`
  passed all 15 search tests; three opt-in benchmarks were ignored.
- Targeted notes tests passed, including property-based equivalence with the
  prior implementation and explicit Unicode/repeated-prefix cases.
- The paired release benchmark passed full ordered-ID and list-output equality
  checks for all 27 case/size combinations.
