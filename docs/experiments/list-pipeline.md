# List and mobile search experiments

Branch: `experiment/simd-search`. Reference: `2aaa0e5`, after the SIMD and
ASCII-notes experiments. Full results, including controls and individual round
medians, are in [list-pipeline-results.json](list-pipeline-results.json).

## Retained changes

1. Cheap type, tag, favorite, and authenticator-presence filters run before text
   matching. The same predicate remains available to post-filtering callers.
2. List requests optionally accept `list.offset` and `list.limit` (1–1000).
   `total` counts all matches before pagination, and `revision` identifies the
   snapshot. Existing callers default to the complete list. Summaries are
   constructed only for the requested page, after filtering and sorting.
3. `list.include_facets` optionally returns global active-item counts, tag
   choices, and Duo account labels. The Android screen caches these by vault
   revision, so tags and Duo navigation do not require transferring every item.
4. Name ordering uses a derived numeric ID/rank cache for larger result sets.
   Edits invalidate it, new data starts empty, and staged copies do not carry
   it. It stores no additional names or secrets. Small sorts (under 128 matches)
   remain direct. A cold selective search also sorts directly; building the
   whole-vault cache requires at least half the stored items to match. A warm
   cache can serve selective sorts without rebuilding it.
5. Mobile loads backend pages of 50 and restarts if subsequent pages belong to
   a different revision. Stale queued searches skip JNI; stale replies cannot
   replace current results. The load-more button can retry failed work.
6. A screen-local cache reuses unchanged row buttons by item ID and revision,
   bounded to 150 bindings. Selection mode binds fresh rows so selection state
   remains correct. This retains the current layout rather than introducing
   RecyclerView; it does not virtualize every row already loaded by scrolling.
7. Mobile typing delay adapts to completed native query time and vault size:
   75 ms for fast vaults up to 200 items, 120 ms for fast vaults up to 1,000,
   and the existing 220 ms otherwise. Clearing the query schedules immediately.
   These are configured delays, not measured keystroke-to-render times.

## Release Rust benchmarks

The frozen baseline is `src/vault/query_list_reference.rs`, compiled only for
tests. Both versions run on the same warmed synthetic vault allocation in ABBA
order: two rounds of 15 samples per version. Medians pool the 30 per-sample
mean times. Fixtures are outside timings and result destruction is included.
Names are deterministically shuffled relative to IDs. The type/tag/favorite
cases select 10% of items before a missing text query, so their benefit depends
on that selectivity. This combines the list changes; it does not independently
attribute every gain to one instruction or function.

Machine: Intel i7-1255U, WSL Linux, Rust 1.100.0, standard release profile.
`wire` includes list processing and JSON encoding; it excludes JNI and UI work.

At **10,000 items**, milliseconds per operation:

| Case | Previous | Current | Time change |
| --- | ---: | ---: | ---: |
| Unfiltered, ID order, all results | 7.288 | 7.363 | +1.0% |
| Type constraint plus text search | 1.242 | 0.275 | -77.9% |
| Tag constraint plus text search | 1.272 | 0.329 | -74.2% |
| Favorite constraint plus text search | 1.289 | 0.287 | -77.7% |
| Name order, all results, warm cache | 11.154 | 10.269 | -7.9% |
| First 50 name-ordered results | 11.168 | 0.606 | -94.6% |
| First 50 plus navigation facets | 11.117 | 0.862 | -92.2% |

Offset pagination rescans the current query for each page. Reading every page
may take more total work than one complete-list request; the measured gain is
for reaching the first visible page and deferring unseen data. Complete-list
callers retain the unpaginated default. The row cache also keeps the existing
incremental layout rather than bounding all already-attached views.

The first-page comparison changes output volume deliberately: the previous
app requested every summary, while the new app requests 50. Both report the
same total and the candidate page's ordered IDs are checked against the prefix
of the original complete result. Navigation facets preserve the information
needed outside that prefix.

The corresponding first-page JSON fell from **2,661,826 bytes to 13,416 bytes**
including facets. Warm name sorting without JSON took 7.084 ms versus 6.134 ms
(13% less time). An earlier ID-ordered-name fixture showed little benefit from
cached sorting; it is useful when names need significant reordering.

Cold first-page processing (both metadata and order caches initially empty,
without facets) took 10.950 ms versus 6.749 ms at 10,000 items. Small 10-item
cold cases were essentially unchanged. The selective-cache guard was added
after these timings and is checked for correctness; the reported broad-list
workloads take the same cache-eligible path. No timing claim is made for cold
selective searches.

Small vault first-page **with facets**, including JSON encoding:

| Items | Previous | Current | Time change |
| --- | ---: | ---: | ---: |
| 10 | 3.50 µs | 3.74 µs | +6.9% |
| 100 | 43.69 µs | 24.98 µs | -42.8% |
| 1,000 | 646.46 µs | 62.02 µs | -90.4% |

With fewer than 50 items, pagination saves no item transfer and facets add a
small amount of work. These results do not establish a uniform speedup.
Unfiltered complete-list controls were close to unchanged. No statistical
significance is claimed.

## Android JNI and JSON timings

These measurements use an isolated **x86_64 Android 35 emulator**, a debug APK,
and a debug Rust native library, on the Linux laptop. They are not physical
ARM-phone measurements or release-build timings.

Both modes use the current native implementation: unlimited results versus a
50-item page with global facets. ABBA order, six untimed warm calls per round,
nine timed calls per round, 18 timed calls per mode. Timing includes the native
list command, JNI transfer, and Kotlin JSON parsing; it excludes widget drawing
and debounce. Payload-size serialization runs outside the sample loop.

| Items | All results | First page + facets | All-result bytes | Page bytes |
| --- | ---: | ---: | ---: | ---: |
| 10 | 3.70 ms | 3.87 ms | 1,587 | 1,637 |
| 100 | 4.86 ms | 2.58 ms | 15,720 | 7,919 |
| 1,000 | 44.12 ms | 3.35 ms | 158,823 | 7,921 |
| 10,000 | 436.11 ms | 9.73 ms | 1,607,826 | 7,923 |

An earlier run with shorter warmup exaggerated the tiny-vault benefit; the
warmed confirmation above shows slight overhead at 10 items. For large vaults,
transferring and parsing only the visible page is the clear gain. Kotlin fixture
records are simpler than the Rust fixtures, so payload sizes differ between
the two benchmark sets. The JSON report retains all 18 Android samples per
mode. Emulator runtime can vary; do not extrapolate these absolute times to
the phone or to UI rendering.

## Reproduction and validation

```sh
PM_BENCH_SIZES=10,100,1000,10000 \
PM_BENCH_SAMPLES=15 PM_BENCH_SAMPLE_MS=20 \
cargo test --locked --release --no-default-features --lib \
  list_pipeline_benchmarks -- --ignored --nocapture --test-threads=1
```

For Android, build matching app/test APKs with the current native library.
On an isolated emulator, run `ListPerformanceTest` alone with instrumentation
argument `benchmarkLists=true` to enable timings. Its default CI run skips the
optional timing method and exercises paging, revision changes, and row reuse.
Each class needs a fresh instrumentation process; use the repository runner.
No personal vaults, clipboard writes, screenshots, or network services are used.

- Full Rust validation and CLI-only checks passed on Windows and Linux.
- Full shared validation, including extension coverage, passed on Linux.
- Android APK build, JVM unit tests, and lint passed.
- Emulator tests passed: list paging and row reuse, mobile redesign flows,
  native parity, and UI parity. The latter three use their existing test classes.
- The final cache guard passed full shared validation on Linux and targeted
  Windows tests plus Clippy. Its fresh Android APK passed the paging/reuse UI
  test again. CLI-only checks passed on both desktop platforms.
- Physical-phone timings, optimized Android release timings, and browser E2E
  were not run.
- Raw logs and intermediate/confirmed data remain in `test-results/list-performance/`.
