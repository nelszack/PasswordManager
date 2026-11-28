# Cumulative performance: before the experiment versus now

Baseline: `4f70d7d`, immediately before the SIMD experiment branch. Current
measured production code: `2f3345e`, including all retained optimizations through bulk
edits, result cursors, RecyclerView and incremental refresh.

A subsequent tuning experiment for the slower cases is documented in
[search-dispatch.md](search-dispatch.md), including a fresh original-baseline recheck.

## Fresh cumulative comparison

This run compares the original **search and sorting algorithms together** with
the current pipeline. Both frozen function bodies were verified byte-for-byte
against `18a68f5`, whose query implementation is unchanged from `4f70d7d`.
They run in one optimized binary on the same synthetic vault allocations,
sharing the summary DTO and serializer. This is an original-algorithm replay,
not a benchmark of a complete original application binary.

Intel i7-1255U, WSL Linux, Rust 1.100.0, standard release profile, no native CPU
flags. All rows include JSON serialization and result destruction, exclude
fixture setup, and use warm metadata/order caches. ABBA order, nine samples
per block, eighteen sample means per implementation, five-millisecond target
samples. Reported times are pooled medians. Small differences are not evidence
of statistical significance. Names are shuffled relative to IDs; type, tag and
favorite cases retain 10% of items before a missing text query. Notes are ASCII;
Unicode-name queries are included. Unicode-notes and repeated-prefix fallbacks
are covered by existing correctness tests, not separately timed here.

These are direct original-to-current comparisons. The percentages from earlier
stage reports have **not** been multiplied.

### 10,000-item vault

| Operation | Before | Now | Time change |
|---|---:|---:|---:|
| Name hit | 0.424 ms | 0.391 ms | -7.7% |
| Name miss | 0.367 ms | 0.388 ms | +5.8% |
| General query hit | 2.238 ms | 1.682 ms | -24.9% |
| General query miss | 1.839 ms | 1.200 ms | -34.8% |
| Single-character query | 4.882 ms | 4.854 ms | -0.6% |
| Unicode name | 5.566 ms | 5.039 ms | -9.5% |
| Explicit notes | 1.577 ms | 1.363 ms | -13.5% |
| Public custom field | 7.141 ms | 6.199 ms | -13.2% |
| Selective name + general query | 1.966 ms | 0.408 ms | -79.2% |
| Type filter + text miss | 1.929 ms | 0.278 ms | -85.6% |
| Tag filter + text miss | 2.119 ms | 0.335 ms | -84.2% |
| Favorite filter + text miss | 2.150 ms | 0.289 ms | -86.6% |
| All summaries, ID order (control) | 5.315 ms | 5.429 ms | +2.2% |
| All summaries, name order | 10.722 ms | 9.730 ms | -9.3% |
| First visible page + navigation | 9.628 ms | 0.954 ms | -90.1% |
| Return after editing one item | 10.267 ms | 0.676 ms | -93.4% |

All ordinary search/control rows return identical complete JSON and assert its
equality before timing. Two workflow rows intentionally reduce output volume:

- **First visible page:** before, return every summary; now, return 50 plus global
  navigation facets and a cursor. Ordered IDs are checked against the original
  prefix, and both report the same total. This models getting useful data for
  the first screen; it does not measure drawing it or cold startup.
- **Return after editing:** before, fetch the complete name-ordered list again;
  now, patch the first `min(vault size, 1000)` loaded summaries using a delta.
  The rename/save is outside timing. This applies to a single intervening commit
  on an unfiltered list; other cases safely reload a fresh page.

### Small and medium vaults

| Items | First screen: before → now | After edit: before → now | General query miss: before → now |
|---:|---:|---:|---:|
| 10 | 0.0041 → 0.0045 ms | 0.0051 → 0.0020 ms | 0.0015 → 0.0009 ms |
| 100 | 0.0408 → 0.0238 ms | 0.0501 → 0.0088 ms | 0.0134 → 0.0078 ms |
| 1,000 | 0.4946 → 0.0641 ms | 0.5928 → 0.0658 ms | 0.1390 → 0.0790 ms |
| 10,000 | 9.6276 → 0.9536 ms | 10.2667 → 0.6763 ms | 1.8388 → 1.1997 ms |

At ten items, the first-screen request was 9.4% slower in this run
(about 0.39 microseconds extra) and its payload slightly larger.
There is no paging-volume benefit when the whole vault already fits on one page.
The 10,000-item name-miss regression and ID-order control also show why this is
not a universal speedup or a single whole-application percentage.

### First-screen response size

| Items | Original complete response | Current page + facets + cursor |
|---:|---:|---:|
| 10 | 2,633 bytes | 2,740 bytes |
| 100 | 26,260 bytes | 13,258 bytes |
| 1,000 | 264,223 bytes | 13,358 bytes |
| 10,000 | 2,661,826 bytes | 13,460 bytes |

These fixtures have two global tags and no Duo enrollments. Facets can grow
with the number of tags or Duo account labels in a real vault.

## Additional measurements, kept separate

The following are already measured comparisons of strategies in the current
backend, from [cursors-bulk.md](cursors-bulk.md). They are not extra multipliers
for the cumulative table and are not timings from a pristine original binary.
Bulk compares the original individual-save strategy with one atomic batch.
Paging compares repeated offset searches with a retained result cursor, starting
after the first page. The original mobile UI fetched every item at once, so it
had no equivalent later-page request.

| Items | Tag selected: separate saves → batch | Trash selected: separate saves → batch | Up to 19 later pages: scans → cursor |
|---:|---:|---:|---:|
| 10 | 0.214 → 0.043 ms | 0.210 → 0.032 ms | No later page |
| 100 | 2.141 → 0.163 ms | 2.123 → 0.137 ms | 0.020 → 0.019 ms |
| 1,000 | 16.419 → 0.903 ms | 16.418 → 0.874 ms | 0.824 → 0.398 ms |
| 10,000 | 217.878 → 11.108 ms | 217.634 → 11.598 ms | 6.379 → 0.325 ms |

Bulk selects `min(vault size,20)` items. Timings include encryption and durable
replacement in WSL temporary storage; exclude key derivation, JNI and sync.

## Every retained change and what it buys

| Area | Before this branch | Current behavior |
|---|---|---|
| Substring matching | Repeated standard-library substring searches | One reusable SIMD-capable finder per normalized filter, also used by desktop query preparation |
| Notes | Temporary lowercase notes buffers on the general search path | Allocation-free ASCII fast path, bounded candidate attempts; Unicode/repeated-prefix fallback keeps existing semantics and wipes temporary buffers |
| Predicate order | General query/notes work before independent constraints; public fields after notes | Cheap independent text/type/tag/favorite/TOTP constraints first; public custom fields before notes |
| Name ordering | Repeated comparison sorting | Numeric rank cache for sufficiently large result sets, with guards for cold/selective queries and invalidation on edits |
| Initial mobile list | Build/transfer every matching summary | Fetch 50 with totals and global navigation facets; defer unseen summaries |
| Later pages | Offset pages initially repeated search and sort | Bounded session-local ordered-ID cache; revision-bound cursors, no cached query text or secrets |
| Superseded queries | Queued work could still enter JNI | Skip obsolete queued searches and ignore stale results |
| Typing delay | Fixed 220 ms | 75 ms for fast vaults ≤200 items, 120 ms for fast vaults ≤1000; otherwise 220 ms; clear query immediately. Configuration, not measured end-to-end latency |
| Multi-item tag/trash | One durable save per selected item | One revision-checked atomic save for the complete selection |
| Mobile row widgets | One widget per loaded result; an intermediate 150-binding cache only reused rows across queries | RecyclerView virtualizes attached rows and resets actions/accessibility on reuse |
| After editing | Rebuild the list screen and reload summaries | Preserve the RecyclerView/scroll manager; update only changed summaries/rows when the change set permits |
| Navigation controls | Could be rebuilt while appending pages | Reuse unchanged tag and Duo controls across pages |

The superseded 150-binding row cache was removed when RecyclerView replaced it;
it is not an additional cache still layered underneath the current list.

## Android and UI evidence

The previous paging-stage emulator experiment measured all-results versus a
50-result response at 10,000 items: **436.11 → 9.73 ms** including JNI and Kotlin
JSON parsing ([list-pipeline.md](list-pipeline.md)). The latest cursor experiment
measured a later 50-item request: **8.58 → 2.32 ms**
([cursors-bulk.md](cursors-bulk.md)). These are different workloads and historical
runs, not one fresh original-APK versus final-APK benchmark; do not divide their
endpoints or multiply the ratios.

Final emulator UI checks verified fewer than 30 attached list children with
at least 100 of 120 synthetic items loaded, preservation of the same list and
adapter across navigation, reuse of unchanged summary objects, one commit per
bulk action and rejection of stale confirmations. The loaded summary model
still grows as pages load; widget virtualization does not bound all metadata.
No numeric rendering/FPS improvement, physical-phone/ARM performance, release
Android timing, unlock speedup or whole-application percentage is claimed.

## Reproduce and audit

```sh
PM_BENCH_SIZES=10,100,1000,10000 PM_BENCH_SAMPLES=9 PM_BENCH_SAMPLE_MS=5 \
  cargo test --locked --release --no-default-features --lib cumulative_benchmarks \
  -- --ignored --nocapture --test-threads=1
```

[cumulative-results.json](cumulative-results.json) retains all 256 raw records,
64 paired comparisons, payload sizes, reference verification and configuration.
The new release benchmark passed its equality assertions and Linux Clippy.
Production code is unchanged from the previously validated `2f3345e`.
Local full logs are under `test-results/cumulative/` (ignored by Git).
