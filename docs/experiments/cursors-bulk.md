# Reusable list pages, atomic bulk actions and virtual mobile rows

Implemented on `experiment/simd-search`, following `191e054` (the first list
pipeline experiments). All workloads use synthetic vaults and private temporary
storage. No personal vault or phone is involved.

## What changed

- Mobile tagging/trashing sends one revision-checked `Bulk` command. All targets
  validate before a single staged transaction; failure before durable replacement
  leaves every item unchanged. A durability error after replacement means the
  entire batch committed. The server permits 1–1,000 distinct active IDs.
- List callers can opt into `cache_results` with a page limit. The first response
  supplies an opaque cursor; subsequent pages use that cursor, offset and limit
  without repeating matching or sorting. A cursor is usable only in its original
  vault and revision. Existing callers retain their previous behavior.
- Four result sets are retained per unlocked vault, each capped at 100,000 IDs
  and expiring after five minutes without use. They contain IDs, revision and
  ordering policy, with no query text or item summaries. IDs/tokens are zeroized
  when their last in-memory owner drops; locking/replacing the vault drops them.
- Android mounts a `RecyclerView` directly in the page body. Headers and the
  accessible “Show more” footer have separate adapters. Only visible rows and a
  small recycler pool own widgets; bound actions and accessibility actions are
  replaced on reuse. Search/filter controls and selection behavior remain.
  The loaded summary model still grows as pages load; virtualization bounds
  widgets, rather than all metadata memory.
- Returning from a detail/editor page reuses the same list and scroll manager.
  An unfiltered name/ID list can refresh from the last committed change set:
  remove/reinsert changed IDs, then return the loaded order plus changed/new
  summaries. Unchanged JSON objects and rows are reused by `DiffUtil`. Filtered
  lists, expired cursors, multiple intervening commits or changes affecting more
  than 256 IDs fall back to normal snapshot loading. Deep fallback loads restore
  the saved scroll state after recovering the loaded prefix.

No CPU-specific instructions or architecture flags were introduced. These
changes use the same Rust code on desktop and Android, and AndroidX on mobile.

## Release core measurements

Intel Core i7-1255U PC, WSL Linux; optimized Rust (`cargo test --release
--no-default-features`). Setup, fixture cloning and initial encrypted-file writes
are outside timers. Timers include output destruction. Durable operations include
encryption and atomic file replacement, on the PC's temporary filesystem; they
exclude key derivation and network sync. Absolute file timings depend on storage.

Each pair ran in ABBA order, five samples per block (ten sample means per mode),
three calibration operations per block, two-millisecond target sample duration.
The table pools each mode's sample means and reports their median. Subsequent-page
requests include summary serialization to JSON. One hundred items has one later
page; 1,000 and 10,000 items have nineteen later pages (950 summaries). The first
page and creation of its cached ordering are outside that particular timer.

| Vault items | Later pages: repeat scan → cursor | Refresh loaded prefix: full → delta | Tag selected: individual → bulk | Trash selected: individual → bulk |
|---:|---:|---:|---:|---:|
| 10 | No later page | 0.0040 → 0.0018 ms | 0.214 → 0.043 ms | 0.210 → 0.032 ms |
| 100 | 0.0201 → 0.0189 ms | 0.0396 → 0.0066 ms | 2.141 → 0.163 ms | 2.123 → 0.137 ms |
| 1,000 | 0.824 → 0.398 ms | 0.488 → 0.048 ms | 16.419 → 0.903 ms | 16.418 → 0.874 ms |
| 10,000 | 6.379 → 0.326 ms | 1.937 → 0.372 ms | 217.878 → 11.108 ms | 217.634 → 11.598 ms |

Bulk actions select `min(vault size, 20)` items, with the same tag semantics and
active items for both modes. Refresh renames one item after loading
`min(vault size, 1000)` summaries; both alternatives include global facets and JSON
serialization. Saving that rename happens outside the refresh timer. A delta
still scans global facets and copies IDs; it does not promise constant-time
refresh. Tiny lists do too little work for later-page caching to matter.

### Initial cursor setup

Cold name-order caches, with shared search metadata warmed by calibration;
first 50 summaries plus global facets and JSON. Nine samples per ABBA block
(eighteen sample means per mode), otherwise the same release configuration.

| Items | First page without cursor | First page with cursor |
|---:|---:|---:|
| 10 | 0.00593 ms | 0.00609 ms |
| 100 | 0.04447 ms | 0.04452 ms |
| 1,000 | 0.446 ms | 0.396 ms |
| 10,000 | 6.034 ms | 6.184 ms |

There is no reliable first-page speedup: cursor creation adds work. The 10-item
case adds about 0.16 microseconds, while 10,000 items adds about 0.15 ms in this
run. The 1,000-item reversal illustrates run-to-run variation. These are separate
cold-order measurements; do not compare them directly with the warm later-page
numbers. Four empty-loop paging records for the 10-item fixture are retained in
the raw data for completeness and explicitly excluded from paging conclusions.

## Android JNI measurements

Android 35, x86_64 debug build, isolated headless emulator on the 4-core / 7.7 GiB
Linux laptop. Fresh native code and APKs were installed in place. This measures
one page of 50 summaries (all ten summaries for the smallest fixture), including
JNI, serialization and Kotlin JSON parsing. Offset is 50 for vaults above 50
items; the 10-item row repeats offset zero only to expose cursor overhead.

ABBA order, nine timed calls per block (eighteen per mode), 150 alternating warmup
calls per size plus five more per block. The first exploratory run had only five
warmups and showed a JIT transition in the smallest fixture; it was excluded.
No Gradle build or other test suite ran during the reported timing pass.

| Items | Repeat search/order | Cached cursor | Change |
|---:|---:|---:|---:|
| 10 | 0.733 ms | 0.796 ms | +8.6% (0.063 ms) |
| 100 | 2.381 ms | 2.320 ms | −2.6% |
| 1,000 | 3.245 ms | 2.324 ms | −28.4% |
| 10,000 | 8.576 ms | 2.321 ms | −72.9% |

Small vaults do not need a second page in the actual mobile list. Cursor lookup
has overhead, and the smallest synthetic repeated request shows it. Larger
vaults benefit while JNI/JSON establishes a fairly fixed cost per 50-summary
response. These debug emulator timings do not predict absolute phone timings.
The bulk and refresh tables above are release **PC** results, not Android ones.

## Validation and limits

- Full Rust validation, generated references/contracts, Clippy and CLI-only
  compatibility passed on Windows and WSL Linux. Final benchmark additions also
  compiled in release and passed formatting/Clippy on both platforms.
- Extension unit tests and coverage checks passed.
- Fresh x86_64 native library, debug APK, test APK, all 13 JVM tests and Android
  lint passed, including the final reuse of unchanged navigation controls.
- Isolated emulator tests passed for virtual list paging/recycling, a filtered
  refresh after deletion, reuse of unchanged summary objects after a single
  commit, atomic UI tag/trash actions and stale confirmation rejection. With
  120 synthetic items and at least 100 loaded, fewer than 30 list children were
  attached. The actual `RecyclerView` and adapter survive detail navigation.
- The final build passed `ListPerformanceTest`, `MobileRedesignTest`,
  `MobileParityNativeTest` and `MobileParityTest`. A race in the test itself
  (pressing Back before asynchronous details navigation completed) was fixed
  with an explicit page wait before the successful rerun.
  Rust tests cover cursor eviction, cross-vault rejection, invalid/stale
  selections, rollback before replacement, all-committed durability errors, name
  ordering in both directions, and shared server reads preserving a delta.
- No physical phone, ARM performance, release Android, UI frame time or network
  sync timing was measured. Widget virtualization is behaviorally verified;
  there is no claimed FPS or end-to-end rendering speedup.

The JSON companion contains all raw sample means and Android call times,
configuration, exclusions and validation notes. Local full logs are in
`test-results/cursors-bulk/` (ignored by Git).

## Reproduction

Run on a development machine (the local maintenance skill offloads these heavy
Rust builds to the Windows PC):

```sh
PM_BENCH_SIZES=10,100,1000,10000 PM_BENCH_SAMPLES=5 PM_BENCH_SAMPLE_MS=2 \
  cargo test --locked --release --no-default-features --lib cursor_bulk_benchmarks \
  -- --ignored --nocapture --test-threads=1
PM_BENCH_SIZES=10,100,1000,10000 PM_BENCH_SAMPLES=9 PM_BENCH_SAMPLE_MS=2 \
  cargo test --locked --release --no-default-features --lib cursor_setup_benchmarks \
  -- --ignored --nocapture --test-threads=1
```

For the isolated emulator, build fresh JNI and both APKs, install in place, then
run `ListPerformanceTest` in its own instrumentation process with
`-e benchmarkCursors true`. Default functional runs skip timing methods.
Raw sample records and environment/validation notes accompany this report.
