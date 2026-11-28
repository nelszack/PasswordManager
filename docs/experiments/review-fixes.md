# Follow-up to the Opus 5.5 high review

Source review covered `4f70d7d..10d7830`. It found no blocking issues and
recommended retaining the optimization branch, with Android behavior fixes,
cache hardening and additional regression coverage. This follow-up implements
those recommendations. It introduces no new performance claims.

## Android behavior

- A cached list now consumes a pending Search shortcut and focuses its existing
  pinned search field. Focus is posted only to an attached field, so later list
  rebuilds cannot unexpectedly consume the old shortcut.
- Bulk tag/trash errors trigger a **read-only** selection reconciliation and
  page reload. Existing active IDs remain selected, including off-page IDs;
  deleted/purged IDs are removed. During recovery, the selected IDs and visible
  page must agree on the vault revision before the action buttons are enabled. If the vault
  keeps changing, automatic read retries stop and an explicit Refresh action
  remains available. Selection toggles are ignored during reconciliation.
- Mutations are never retried automatically. A conflict or a committed-but-
  unconfirmed durability result remains visible for review. A fresh user
  confirmation is required for another write. A committed trash operation drops
  its now-inactive selected IDs during reconciliation.
- Selection additions stop at 1,000 with an explanatory message. Deselecting at
  the cap remains possible, and the action buttons defensively reject an
  oversized selection.
- Only initial/offset-zero query measurements update the typing-delay signal;
  inexpensive cursor continuations no longer overwrite it.
- Each row widget owns reusable normal/selected backgrounds, chevron and mutable
  badge decorations. Fixed styling and RecyclerView layout parameters are set
  once, while text and actions are rebound. Recycling clears old copy actions,
  public labels and badge content. No global activity/item-label cache was added.

## Shared backend

The additive read-only `Selection { ids }` command returns only active IDs and
one vault revision, atomically under the existing vault owner. It accepts at
most 1,000 distinct requested IDs, including an empty selection. It transfers
no item names, usernames, notes, passwords or other contents. It uses the same
unlocked-management boundary as List and is available to the shared server and
Android adapter.

Missing derived name ranks now fall back to direct name/ID ordering. Missing or
inactive cursor-page items report cursor expiry, and a missing item encountered
during incremental insertion makes refresh fall back to a reload. These avoid
worker panics if a future mutation misses an invalidation hook; they do not
replace those hooks or attempt to detect every conceivable stale-cache error.
A debug assertion also checks that a read-only worker command cannot change the
vault revision without a session transition.

## Regression coverage

Rust additions cover:

- Incremental refresh after add, restore and purge, for both name/ID ordering and
  both directions, including the following cursor page.
- Bounded selection reconciliation, inactive/missing IDs, atomic revision and
  content-free response shape, plus read-only server behavior and locked access.
- Recovery from deliberately damaged derived caches without panicking, including
  correct ID tie-breaking when a formerly absent ID appears in the name cache.

Android additions cover:

- Cached-list Search focus and consumption of the pending request.
- A conflict caused by deleting one selected item while its confirmation is
  open; the remaining selection is retained and a newly confirmed action saves
  once. No stale action is automatically applied.
- The actual 1,000-item UI cap and deselection/replacement at the boundary.
- Cursor eviction with more than 50 loaded items, waiting for the replacement
  snapshot and restoring a deep scroll position in the same list.
- Long-press and accessibility Copy actions on the very same recycled widget
  after it is rebound to a different item; the test records IDs rather than
  touching the clipboard. Selected styling is also cleared on rebind.

An initial test incorrectly called Android's context-menu/long-press method on
a detached view. The framework threw because that view had no parent. The test
was corrected to assert that long-click is disabled while detached and to
exercise the action after reattachment. Initial failing logs are retained.

## Validation

- Full Rust validation and CLI-only checks passed on Windows and WSL Linux,
  including the new tests, formatting, generated checks and Clippy.
- Fresh Android x86_64 JNI, app APK, instrumentation APK, all 14 JVM tests and
  Android lint passed on the final build.
- All 11 isolated-emulator class runs passed after the test correction, including
  the list suite (7 functional cases; 2 opt-in timing methods skipped), native/UI
  parity, autofill, biometric regression cases and light/dark redesign flows.
  The live interactive biometric test was skipped as intended. Ten synthetic
  screenshots were captured. Tests used in-place APK updates on a read-only AVD;
  no physical phone or personal vault was accessed.
- Extension unit tests, generated-bundle check and coverage gate passed.
- Local logs are under `test-results/review-fixes/` (ignored by Git).

There are no new physical-phone/ARM, Android release, frame-time or end-to-end
latency measurements. Earlier benchmark reports remain historical measurements
of their documented commits and fixtures.

## Pre-PR review: restoring more than 1,000 rows

Local review found that a cursor-expiry reload lost its original restoration
target after the first continuation. A list with more than 1,000 loaded rows
could stop reloading after 1,050 rows and never restore its deep scroll position.
The reload now retains its target across every continuation, restores the saved
position once the prefix is ready, and abandons that target when the user starts
dragging or leaves the pending restoration behind during navigation.

The regression fixture now contains 1,160 entries, loads at least 1,100, opens
entry 1,080, evicts the cursor and verifies the replacement snapshot and restored
position. The test reaches the restoration assertion and fails against the
previous `2de9187` APK, confirming that it detects the defect. The earlier failed
test setup and the conclusive negative-control logs are retained separately in
`test-results/pr-review/`.

The final APKs, all 14 JVM tests and Android lint passed. All 11 isolated-emulator
class runs then passed without retries, including the expanded list regression;
the two opt-in timing tests and live biometric test remained skipped. Ten
light/dark screenshots were captured. This Kotlin-only follow-up reused the
unchanged, freshly built `2de9187` x86_64 JNI library; the Windows/Linux Rust and
extension validation above was not rerun. Final logs and APKs are under
`test-results/pr-review/`.
