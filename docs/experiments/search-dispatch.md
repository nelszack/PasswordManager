# Tuning the slower search/list cases

Follow-up to [cumulative.md](cumulative.md). Immediate baseline: `f143a15`.
The production change adds two simple routes: collect active items directly for
plain lists, and use one prepared finder directly for an isolated name filter.
The generic matcher remains unchanged. Downstream health filters, sorting,
pagination, facets, cursors and incremental refresh still apply.

## Paired comparison with the previous version

Intel i7-1255U / WSL Linux, release Rust 1.100.0, no native CPU flags. Same synthetic
vault allocations, warmed caches, ABBA order, two rounds of 15 samples per mode,
10 ms target samples. Times pool 30 sample means and include complete list
processing, JSON encoding and result destruction. Fixture construction, JNI,
UI drawing, network sync and cold startup are excluded. These isolation fixtures
have ID-ordered names and ASCII notes, unlike the shuffled cumulative fixture.

| Items | Name hit: previous → now | Name miss: previous → now | First page: previous → now |
|---:|---:|---:|---:|
| 10 | 0.34 → 0.29 µs (-14.8%) | 0.33 → 0.29 µs (-10.5%) | 3.18 → 3.06 µs (-3.5%) |
| 100 | 2.12 → 1.68 µs (-20.7%) | 1.71 → 1.36 µs (-20.6%) | 23.47 → 22.46 µs (-4.3%) |
| 1,000 | 19.74 → 13.48 µs (-31.7%) | 16.37 → 12.39 µs (-24.3%) | 44.01 → 36.37 µs (-17.3%) |
| 10,000 | 401.97 → 368.74 µs (-8.3%) | 375.47 → 358.44 µs (-4.5%) | 640.78 → 551.74 µs (-13.9%) |

First-page rows return the **same** 50 summaries, global facets and an opaque
cursor in both modes; the improvement here is not a reduction in response size.
Name-only misses improve about 21–24% at 100–1,000 items and about 5% at 10,000.
Name hits improve too, so the optimization does not rely on predicting a miss.
Plain full lists used about 0–5% less time; at 10,000 items, 6.182 → 5.999 ms.

Other controls remain recorded: small differences run in both directions.
The largest retained positive change was +2.3% for a ten-item single-character
query, about 0.066 µs. Notes at 10,000 items changed +1.6%. No statistical
significance test was performed; small differences should be treated cautiously.

## Fresh check against the original pre-experiment code

A separate paired run uses the same original references and shuffled-name
fixture as the cumulative report. This directly compares against `4f70d7d`;
it does not multiply percentages from earlier runs. It has eighteen sample means
per mode (ABBA, 9 per block), 5 ms target samples, otherwise the same machine and
release profile. Do not compare its absolute times with the ordered-name table.

| Items | Name miss: original → now | First screen: original → now |
|---:|---:|---:|
| 10 | 0.36 → 0.30 µs (-17.5%) | 3.74 → 4.16 µs (+11.1%) |
| 100 | 2.60 → 1.39 µs (-46.6%) | 46.30 → 26.00 µs (-43.8%) |
| 1,000 | 25.87 → 12.54 µs (-51.5%) | 496.53 → 54.79 µs (-89.0%) |
| 10,000 | 405.63 → 373.58 µs (-7.9%) | 9703.39 → 885.84 µs (-90.9%) |

The original name-miss slowdown does not persist in this paired recheck:
at 10,000 items the current path uses about 8% less time than the original.
Unfiltered ID-order full lists are effectively unchanged to slightly faster
(−2.9% at 10,000 items). This does not establish that every future run will show
the same small differences.

For **first screen** in this original-baseline table, the old UI's complete
response is compared with 50 results plus facets/cursor, as in cumulative.md.
The ten-item case still costs about 0.42 µs more than the original (3.74 →
4.16 µs, +11.1%). It transfers the added navigation/cursor information without
saving any rows. We retained those features and the inexpensive consistent path;
there is no claimed elimination of this tiny feature overhead.

## Attempts rejected

- A name-only shortcut using `str::contains` regressed the 100- and 1,000-item
  cases by roughly 28–44%. It was replaced with one prepared finder per query.
- Skipping empty metadata predicates using an extra per-item guard helped some
  paths but added about 12% / 0.58 µs to a zero-match type-filter control at
  1,000 items. The final implementation leaves the generic matcher untouched;
  that control is essentially unchanged in the final run (+0.8%).

The raw JSON retains both rejected comparisons as well as every retained sample
and the fresh cumulative recheck. Full local logs are in
`test-results/dispatch/` (ignored by Git).

## Validation and scope

- Final full Linux Rust validation passed: all tests, generated contracts and
  references, formatting, dependency boundaries and Clippy, plus CLI-only checks.
- The new differential test compares complete JSON over 486 combinations of
  Unicode/empty/missing names, kind/favorite/authenticator filters and trash state.
- Both release benchmark suites passed their ordered-ID/output checks.
- Windows search tests and Clippy passed on the final candidate.
- No new Android APK or phone measurement was made for this follow-up. The Rust
  change is shared with Android; numerical gains above are PC backend results.

```sh
PM_BENCH_SIZES=10,100,1000,10000 PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=10 \
  cargo test --locked --release --no-default-features --lib dispatch_benchmarks \
  -- --ignored --nocapture --test-threads=1
```

[search-dispatch-results.json](search-dispatch-results.json) contains 160 retained
paired records, 40 comparisons, rejected-attempt summaries, and the 256-record
original-baseline recheck. The cumulative suite uses its documented environment
and `cumulative_benchmarks` test filter.
