# Contiguous metadata search and multi-lane Argon2

Branch: `perf/speed-audit`. This experiment follows the earlier search experiments
in [simd-search.md](simd-search.md) and [notes-search.md](notes-search.md).

## Contiguous search columns

Adopted in `src/vault/query.rs` (`CachedColumns`); see "Production results"
below. The standalone experiment that preceded it is in commit `8ad0050`.

Production search runs one `memchr::memmem::Finder` over each item's short
lowercased values, so the vector loop starts again for every value. The
candidate stores the same normalized values in one `Zeroizing` buffer per
column, in active-item order:
- **Names:** the name only.
- **Metadata:** name, username, URLs, tags, custom field names, and public
  custom field values.

Values are separated by `0xFF`. That byte never occurs in UTF-8, so a match
cannot span two values or two items. A single finder scans the whole buffer.
Each hit maps to its item by walking an end-offset array forward, and the scan
then resumes at the next item. Notes and secret field values are never placed
in a column.

`contiguous_columns_match_per_field_search` checks that both columns return the
same ordered IDs as the per-field search. It covers hits, misses, single bytes,
Unicode, U+00FF, and an empty needle.

### Method

- **Machine and toolchain:** Intel i7-1255U, WSL Linux, Rust 1.100.0, the
  repository release profile, and no native CPU flags.
- **Fixture and timing:**
  - The synthetic fixture from `benchmarks.rs` is used.
  - Both variants scan the same warmed allocations in ABBA order: two rounds
    of 15 samples, 20 ms each.
  - Medians pool the 30 sample means.
  - The finder is built inside both timings, as production builds it per
    request.
- **Comparisons:**
  - The **name** column is compared with the real name-only `search_items`
    fast path.
  - The **metadata** column is compared with the production per-field metadata
    scan with notes removed. Notes are excluded on both sides.

```sh
PM_BENCH_SIZES=100,1000,10000 PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=20 \
cargo test --locked --release --no-default-features --lib contiguous \
  -- --include-ignored --nocapture --test-threads=1
```

### Results at 10,000 items

All times are in microseconds.

| Column | Query | Per item / field | Contiguous | Change |
| --- | --- | ---: | ---: | ---: |
| Name | `account 000099` (1 hit) | 351.5 | 8.2 | -97.7% |
| Name | `missing-account` | 344.0 | 7.9 | -97.7% |
| Name | `e` (every item) | 213.7 | 32.4 | -84.9% |
| Name | `école` (every item) | 245.5 | 61.5 | -75.0% |
| Metadata | `person-1` | 662.0 | 68.0 | -89.7% |
| Metadata | `missing-account` | 697.7 | 59.4 | -91.5% |
| Metadata | `production synthetic` | 718.7 | 107.7 | -85.0% |
| Metadata | `e` | 238.4 | 38.5 | -83.9% |

- **1,000 items:** selective queries ran 86–95% faster. Dense queries ran
  10–38% faster.
- **100 items:** results ranged from equal to 92% faster.

The first run mapped each hit with a binary search over the remaining offsets,
which is O(log n) per hit. It was 44–611% *slower* than per-item search for
queries matching every item. The forward walk fixed this. That run's records are
kept for comparison.

### Costs and limits

- **Build cost:** at 10,000 items, building the column costs 247 µs for names
  and 963 µs for metadata. The column would be rebuilt after each edit or
  unlock, so the first search after a change costs about the same as today.
- **General queries still scan notes:** every item whose metadata does not
  match still needs its secret notes searched one item at a time. For a general
  query with no match, notes dominate, so the whole-request gain is smaller than
  the metadata column alone suggests.
- **Notes stay out of every column:** the notes column was rejected, because
  caching lowercased notes would add long-lived copies of secret text.
- **Not covered:** full `management_list` timing, desktop keystroke latency,
  and Android/ARM were not measured.

### Production results

The production version caches both columns per vault and clears them wherever
the name-order cache is cleared: on item edits, transaction commits, and
wipes. Each column also records the item ID at every position. If the item
list ever changes without the cache being cleared, search checks those items
directly instead of trusting the column.

Two kinds of search skip the columns:
- **Kind, favourite, tag and code filters:** these searches reject items first,
  so they never index the items they skip.
- **One-byte general queries:** these usually match early in each name, where a
  direct check is already cheap.

The column buffer is sized exactly before it is filled, so no reallocation
leaves an unwiped copy of the text behind.

`notes_search_paired_benchmarks` (ABBA against the 001c0eb finder reference),
run on the same machine:

| Case at 10,000 items | Reference full list | Now | Change |
| --- | ---: | ---: | ---: |
| Name hit / miss | 374 µs | 100 µs | −73% |
| Name constraint plus general query | 1,706 µs | 273 µs | −84% |
| General query hit | 1,930 µs | 1,138 µs | −41% |
| General query miss | 1,742 µs | 851 µs | −51% |
| Public custom field | 5,518 µs | 4,287 µs | −22% |
| Explicit notes | 1,292 µs | 1,019 µs | −21% |
| One-character query (`e`) | 3,897 µs | 3,856 µs | −1% |
| Unicode name | 3,650 µs | 3,592 µs | −2% |

- **1,000 and 100 items:** the same cases are 23–86% faster.
- **One-character query:** within about 3 µs of the reference.

The first production run used the column for one-byte queries and was 25%
slower in the scan for `e`. A follow-up run then skipped the column for those
queries. It was slower still, because the refactored fallback no longer
stopped at the first matching value. Restoring early exit and keeping the
one-byte rule produced the table above. All five runs are kept in
`test-results/contiguous-search/` (ignored by git).

## Multi-lane Argon2

The test is production memory and passes (64 MiB, t=3), with 1, 2, or 4 lanes.
The parallel rows enabled `argon2`'s `parallel` feature, which uses `rayon`,
through a temporary crate feature. It was not committed. Each case ran two
rounds of 10 samples on the same machine.

| Lanes | Sequential lanes | Parallel lanes (rayon) |
| ---: | ---: | ---: |
| 1 (current) | 114.7 ms | 119.3 ms |
| 2 | 113.6 ms | 85.8 ms |
| 4 | 102.5 ms | 71.3 ms |

On this PC, four parallel lanes cut unlock derivation from about 115 ms to
71 ms (−38%). Lanes without `rayon` gain almost nothing.

Adopting it would:
- change the KDF settings for new vaults and rekeys only;
- add `rayon`, `rayon-core`, and the `crossbeam` crates to the audited
  dependency tree.

Adopted: new vaults and rekeys use four lanes with the `parallel` feature.
Existing vaults keep the lane count recorded in their header until the next
password change. Builds from before this change can still open four-lane
vaults, because headers accept 1–16 lanes; they just take longer. The phone
(Samsung A71, arm64, no Argon2 NEON path) has not been measured yet.
