package dev.nelszack.passwordmanager

import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Synthetic JNI/UI checks and opt-in timings. Use the isolated emulator, one class per process. */
@RunWith(AndroidJUnit4::class)
class ListPerformanceTest {
    companion object {
        @org.junit.ClassRule @JvmField val vault = SyntheticVaultRule("list-performance")
    }

    private fun fixture(size: Int) {
        Vault.requestWithKey("create_key", Vault.keyReply("new_key_file").second)
        val entries = JSONArray()
        for (id in 1..size) entries.put(
            JSONObject()
                .put("name", "Account %05d".format(java.util.Locale.ROOT, id))
                .put("username", "synthetic-$id")
                .put("password", "synthetic-only-password")
                .put("notes", "Synthetic private notes ".repeat(8)),
        )
        val bytes = entries.toString().toByteArray(Charsets.UTF_8)
        try {
            val preview =
                Vault.transfer("import_items", bytes, "conflicts" to "skip", "preview" to true).data
                    as JSONObject
            Vault.transfer(
                "import_items",
                bytes,
                "conflicts" to "skip",
                "preview" to false,
                "review_token" to preview.getString("review_token"),
            )
        } finally {
            bytes.fill(0)
        }
    }

    @Test
    fun virtualRowsPageRecycleAndRefreshAfterEdits() {
        vault.requireUnlocked()
        fixture(120)
        Vault.command(VaultCommands.addTags(120, listOf("Beyond first page")))
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("120 items in your vault")
        lateinit var recycler: androidx.recyclerview.widget.RecyclerView
        lateinit var adapter: androidx.recyclerview.widget.ConcatAdapter
        var unchanged: JSONObject? = null
        scenario.onActivity { a ->
            recycler =
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single()
            adapter = recycler.adapter as androidx.recyclerview.widget.ConcatAdapter
            unchanged =
                adapter.adapters.filterIsInstance<VaultRowsAdapter>().single().currentList.first()
            assertTrue("Only visible rows are attached", recycler.childCount < 30)
        }
        screen.click("Account 00001")
        screen.waitFor("Edit item")
        Vault.command(VaultCommands.delete(2))
        screen.back()
        screen.waitFor("119 items in your vault")
        scenario.onActivity { a ->
            assertSame(
                recycler,
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single(),
            )
            assertSame(adapter, recycler.adapter)
            val rows = adapter.adapters.filterIsInstance<VaultRowsAdapter>().single().currentList
            assertEquals(50, rows.size)
            assertSame(
                "Unchanged summaries survive an incremental refresh",
                unchanged,
                rows.first(),
            )
            assertFalse(rows.any { it.getLong("id") == 2L })
            assertEquals(51L, rows.last().getLong("id"))
            recycler.scrollToPosition(45)
        }
        // Scrolling to the end requests the next cached page, without retaining 100 widgets.
        val end = SystemClock.elapsedRealtime() + 15000
        var loaded = 0
        while (loaded < 100 && SystemClock.elapsedRealtime() < end) {
            vault.drain()
            scenario.onActivity {
                loaded = adapter.adapters.filterIsInstance<VaultRowsAdapter>().single().itemCount
                recycler.scrollBy(0, 600)
                assertTrue(
                    "Attached widgets must stay bounded while paging",
                    recycler.childCount < 30,
                )
            }
            Thread.sleep(50)
        }
        assertTrue("Expected second page", loaded >= 100)
        scenario.onActivity {
            val rows = adapter.adapters.filterIsInstance<VaultRowsAdapter>().single().currentList
            assertEquals(rows.size, rows.map { it.getLong("id") }.toSet().size)
            recycler.scrollToPosition(1)
        }
        screen.waitFor("Account 00001")
        screen.input("Search your vault", "Account 00120")
        screen.waitFor("1 item found")
        screen.clickRow("Account 00120")
        screen.waitFor("Edit item")
        screen.back()
        screen.waitFor("1 item found")
        // Filtered views use a fresh page after edits; they never patch against another filter.
        Vault.command(VaultCommands.delete(120))
        screen.click("Tools")
        screen.click("Vault")
        screen.waitFor("0 items found")
    }

    @Test
    fun modelPatchesOnlyKnownRowsAndRejectsMixedSnapshots() {
        fun entry(id: Long, revision: Long = 1) =
            JSONObject().put("id", id).put("revision", revision)
        val model = VaultListModel()
        assertTrue(
            model.page(
                JSONObject()
                    .put("revision", 1)
                    .put("total", 3)
                    .put("items", JSONArray().put(entry(1)).put(entry(2)))
                    .put("cursor", "old"),
                0,
            ),
        )
        val unchanged = model.rows[0]
        assertFalse(model.page(JSONObject().put("revision", 2).put("items", JSONArray()), 2))
        assertTrue(
            model.patch(
                JSONObject()
                    .put("revision", 2)
                    .put("total", 3)
                    .put("cursor", "new")
                    .put("order", JSONArray(listOf(1, 3)))
                    .put("items", JSONArray().put(entry(3))),
            ),
        )
        assertSame(unchanged, model.rows[0])
        assertEquals(listOf(1L, 3L), model.rows.map { it.getLong("id") })
        assertFalse(
            model.patch(JSONObject().put("order", JSONArray(listOf(99))).put("items", JSONArray())),
        )
        assertEquals(2, model.rows.size)
    }

    @Test
    fun mobileBulkActionsCommitOnceAndKeepSelectionBoundToItsRevision() {
        vault.requireUnlocked()
        fixture(10)
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("10 items in your vault")
        var revision = Vault.commandJson(VaultCommands.search(limit = 1)).getLong("revision")
        screen.click("Select items")
        screen.click("Account 00001")
        screen.click("Account 00002")
        screen.click("Add tag…")
        val tags = screen.latestDialog()
        scenario.onActivity {
            screen
                .views(tags.window!!.decorView)
                .filterIsInstance<android.widget.EditText>()
                .single()
                .setText("Work")
            tags.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick()
        }
        screen.waitFor("Tagged 2 items “Work”.")
        var page = Vault.commandJson(VaultCommands.search())
        assertEquals(revision + 1, page.getLong("revision"))
        assertEquals(
            2,
            page.getJSONArray("items").objects().count { VaultCommands.tags(it).contains("Work") },
        )
        revision = page.getLong("revision")
        screen.click("Select items")
        screen.click("Account 00001")
        screen.click("Account 00002")
        screen.click("Move 2 to trash")
        val trash = screen.latestDialog()
        scenario.onActivity {
            trash.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick()
        }
        screen.waitFor("8 items in your vault")
        page = Vault.commandJson(VaultCommands.search())
        assertEquals(revision + 1, page.getLong("revision"))
        assertFalse(page.getJSONArray("items").objects().any { it.getLong("id") in listOf(1L, 2L) })
        // A concurrent mutation while the confirmation dialog is open must reject the old
        // selection.
        revision = page.getLong("revision")
        screen.click("Select items")
        screen.click("Account 00003")
        screen.click("Account 00004")
        screen.click("Add tag…")
        val stale = screen.latestDialog()
        Vault.command(VaultCommands.delete(4))
        scenario.onActivity {
            screen
                .views(stale.window!!.decorView)
                .filterIsInstance<android.widget.EditText>()
                .single()
                .setText("Stale")
            stale.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick()
        }
        screen.waitFor(
            "Review the refreshed selection. Vault changed; refresh the selection before applying it",
        )
        screen.waitFor("1 selected")
        page = Vault.commandJson(VaultCommands.search())
        assertEquals(revision + 1, page.getLong("revision"))
        assertFalse(page.getJSONArray("items").objects().any { "Stale" in VaultCommands.tags(it) })
        screen.click("Add tag…")
        val retry = screen.latestDialog()
        scenario.onActivity {
            screen
                .views(retry.window!!.decorView)
                .filterIsInstance<android.widget.EditText>()
                .single()
                .setText("Reviewed")
            retry.getButton(android.content.DialogInterface.BUTTON_POSITIVE).performClick()
        }
        screen.waitFor("Tagged 1 item “Reviewed”.")
        page = Vault.commandJson(VaultCommands.search())
        assertEquals(revision + 2, page.getLong("revision"))
        assertFalse(page.getJSONArray("items").objects().any { it.getLong("id") == 4L })
        assertTrue(
            VaultCommands.tags(
                    page.getJSONArray("items").objects().single { it.getLong("id") == 3L },
                )
                .contains("Reviewed"),
        )
    }

    @Test
    fun theListSortsAndStarsTheSelectedItems() {
        vault.requireUnlocked()
        fixture(5)
        Vault.command(VaultCommands.update(3, "Account 00003", "synthetic-3", "changed-secret"))
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("5 items in your vault")
        fun sort(order: ListSort) =
            scenario.onActivity { a ->
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<android.widget.Spinner>()
                    .single { it.contentDescription == "Sort items" }
                    .setSelection(order.ordinal)
            }
        fun awaitFirst(name: String) {
            val end = SystemClock.elapsedRealtime() + 15000
            var shown = emptyList<String>()
            while (shown.firstOrNull() != name && SystemClock.elapsedRealtime() < end) {
                Thread.sleep(50)
                vault.drain()
                scenario.onActivity { a ->
                    shown =
                        screen
                            .views(a.window.decorView)
                            .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                            .flatMap(screen::views)
                            .filterIsInstance<android.widget.TextView>()
                            .filter { it.text.startsWith("Account ") }
                            .sortedBy { v -> IntArray(2).also(v::getLocationOnScreen)[1] }
                            .map { it.text.lineSequence().first() }
                }
            }
            assertEquals("Shown: $shown", name, shown.firstOrNull())
        }
        try {
            awaitFirst("Account 00001")
            sort(ListSort.NameReversed)
            awaitFirst("Account 00005")
            sort(ListSort.Changed)
            awaitFirst("Account 00003")
            // The item whose password changed now has the newest one.
            sort(ListSort.OldestPassword)
            awaitFirst("Account 00001")
        } finally {
            sort(ListSort.Name)
        }
        for ((choice, starred) in listOf(0 to 2, 1 to 0)) {
            screen.click("Select items")
            // Starred rows say so.
            val star = if (choice == 0) "" else "★ "
            screen.click("${star}Account 00001")
            screen.click("${star}Account 00002")
            scenario.onActivity { a ->
                screen
                    .views(a.window.decorView)
                    .single { it.contentDescription == "Favorite selected items" }
                    .performClick()
            }
            val dialog = screen.latestDialog()
            scenario.onActivity {
                dialog.listView.performItemClick(null, choice, choice.toLong())
            }
            screen.waitFor(
                if (choice == 0) "Added 2 items to favorites." else "Removed 2 items from favorites.",
            )
            val items = Vault.commandJson(VaultCommands.search()).getJSONArray("items").objects()
            assertEquals(starred, items.count { it.optBoolean("favorite") })
        }
        // Starring one item from its page saves it and hands the change to sync.
        val synced = MobileRedesignFixtureActivity.syncedChanges.get()
        // A row that small screens show without scrolling.
        screen.clickRow("Account 00002")
        screen.clickDescribed("Add to favorites")
        screen.waitForDescribed("Remove from favorites")
        assertTrue(Vault.commandJson(VaultCommands.item(2)).getBoolean("favorite"))
        assertEquals(synced + 1, MobileRedesignFixtureActivity.syncedChanges.get())
    }

    @Test
    fun cachedSearchShortcutFocusesAndConsumesTheRequest() {
        vault.requireUnlocked()
        fixture(10)
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("10 items in your vault")
        var original: androidx.recyclerview.widget.RecyclerView? = null
        scenario.onActivity { a ->
            original =
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single()
            screen.field(a, "Search your vault")!!.clearFocus()
            original!!.requestFocus()
            MainActivity::class
                .java
                .getDeclaredField("pendingShortcut")
                .apply { isAccessible = true }
                .set(a, "search")
            MainActivity::class
                .java
                .getDeclaredMethod("items", String::class.java, String::class.java)
                .apply { isAccessible = true }
                .invoke(a, "", "")
        }
        vault.drain()
        scenario.onActivity { a ->
            assertSame(
                original,
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single(),
            )
            assertTrue(screen.field(a, "Search your vault")!!.hasFocus())
            assertNull(
                MainActivity::class
                    .java
                    .getDeclaredField("pendingShortcut")
                    .apply { isAccessible = true }
                    .get(a),
            )
        }
    }

    @Test
    fun selectionLimitIsEnforcedBeforeSubmittingABulkAction() {
        vault.requireUnlocked()
        fixture(1001)
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("1001 items in your vault")
        screen.click("Select items")
        screen.input("Search your vault", "Account 01001")
        screen.waitFor("1 item found")
        scenario.onActivity { a ->
            val ids = (listField(a, "filters") as ListFilters).selectedIds
            ids.addAll(1L..1000L)
        }
        screen.clickRow("Account 01001")
        screen.waitFor("Select up to 1,000 items at a time.")
        screen.waitFor("1000 selected")
        scenario.onActivity { a ->
            val ids = (listField(a, "filters") as ListFilters).selectedIds
            assertEquals(1000, ids.size)
            assertFalse(1001L in ids)
        }
    }

    @Test
    fun expiredCursorReloadRestoresADeepLoadedPosition() {
        vault.requireUnlocked()
        fixture(1160)
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("1160 items in your vault")
        lateinit var recycler: androidx.recyclerview.widget.RecyclerView
        lateinit var rows: VaultRowsAdapter
        scenario.onActivity { a ->
            recycler =
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single()
            rows =
                (recycler.adapter as androidx.recyclerview.widget.ConcatAdapter)
                    .adapters
                    .filterIsInstance<VaultRowsAdapter>()
                    .single()
            recycler.scrollToPosition(45)
        }
        val end = SystemClock.elapsedRealtime() + 30000
        var loaded = 0
        while (loaded < 1100 && SystemClock.elapsedRealtime() < end) {
            vault.drain()
            scenario.onActivity { a ->
                loaded = rows.itemCount
                if (loaded < 1100) {
                    val more =
                        screen
                            .views(a.window.decorView)
                            .filterIsInstance<android.widget.Button>()
                            .firstOrNull {
                                it.text.startsWith("Show ") && it.text.contains(" more of ")
                            }
                    if (more?.isEnabled == true) more.performClick()
                    else recycler.scrollToPosition(loaded)
                }
            }
            Thread.sleep(50)
        }
        assertTrue("Load 1,100 rows before expiry (loaded $loaded)", loaded >= 1100)
        scenario.onActivity { recycler.scrollToPosition(1080) }
        screen.waitFor("Account 01080")
        var anchor = 0
        scenario.onActivity {
            anchor =
                (recycler.layoutManager as androidx.recyclerview.widget.LinearLayoutManager)
                    .findFirstVisibleItemPosition()
        }
        lateinit var model: VaultListModel
        lateinit var oldCursor: String
        scenario.onActivity { a ->
            val cached = listField(a, "screen")!!
            model =
                cached.javaClass.getDeclaredField("model").apply { isAccessible = true }.get(cached)
                    as VaultListModel
            oldCursor = requireNotNull(model.cursor)
        }
        screen.click("Account 01080")
        screen.waitFor("Edit item")
        // Four new result sets evict the list's old cursor, without altering the vault.
        repeat(4) { Vault.commandJson(VaultCommands.search(limit = 1, cacheResults = true)) }
        screen.back()
        val refreshedBy = SystemClock.elapsedRealtime() + 30000
        var replaced = false
        while (!replaced && SystemClock.elapsedRealtime() < refreshedBy) {
            vault.drain()
            scenario.onActivity {
                replaced =
                    model.cursor != oldCursor &&
                        rows.itemCount >= 1100 &&
                        rows.currentList.firstOrNull() === model.rows.firstOrNull()
            }
            if (!replaced) Thread.sleep(50)
        }
        assertTrue("Wait for the replacement snapshot, not the cached view", replaced)
        screen.waitFor("Account 01080")
        vault.drain()
        scenario.onActivity { a ->
            assertSame(
                recycler,
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<androidx.recyclerview.widget.RecyclerView>()
                    .single(),
            )
            assertTrue(rows.itemCount >= 1100)
            val restored =
                (recycler.layoutManager as androidx.recyclerview.widget.LinearLayoutManager)
                    .findFirstVisibleItemPosition()
            assertTrue(
                "Restore the deep position ($anchor → $restored)",
                kotlin.math.abs(restored - anchor) <= 1,
            )
        }
    }

    @Test
    fun recycledCopyActionsOnlyTargetTheNewItem() {
        vault.requireUnlocked()
        fixture(2)
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("2 items in your vault")
        val copied = mutableListOf<Long>()
        lateinit var recycler: androidx.recyclerview.widget.RecyclerView
        lateinit var adapter: VaultRowsAdapter
        fun item(id: Long, name: String) =
            JSONObject().put("id", id).put("revision", 1).put("name", name).put("kind", "login")
        scenario.onActivity { a ->
            recycler =
                androidx.recyclerview.widget.RecyclerView(a).apply {
                    layoutManager = androidx.recyclerview.widget.LinearLayoutManager(a)
                    itemAnimator = null
                    setItemViewCacheSize(0)
                    recycledViewPool.setMaxRecycledViews(0, 1)
                }
            adapter = VaultRowsAdapter(false, { false }, {}, { copied.add(it.getLong("id")) })
            recycler.adapter = adapter
            a.mountVirtual(recycler)
            adapter.submitList(listOf(item(1, "Alpha recycled")))
        }
        screen.waitFor("Alpha recycled")
        lateinit var old: VaultRowsAdapter.Holder
        var oldAction = 0
        scenario.onActivity {
            old = recycler.findViewHolderForAdapterPosition(0) as VaultRowsAdapter.Holder
            oldAction = old.copyAction
            assertTrue(old.button.performLongClick())
            assertTrue(
                androidx.core.view.ViewCompat.performAccessibilityAction(
                    old.button,
                    oldAction,
                    null,
                ),
            )
            old.style.bind(old.button, "A", true)
            adapter.submitList(emptyList())
        }
        val end = SystemClock.elapsedRealtime() + 10000
        var detached = false
        while (!detached && SystemClock.elapsedRealtime() < end) {
            vault.drain()
            scenario.onActivity { detached = recycler.childCount == 0 }
            if (!detached) Thread.sleep(50)
        }
        assertTrue(detached)
        scenario.onActivity {
            assertFalse(old.button.isLongClickable)
            assertFalse(
                androidx.core.view.ViewCompat.performAccessibilityAction(
                    old.button,
                    oldAction,
                    null,
                ),
            )
            adapter.submitList(listOf(item(2, "Beta recycled")))
        }
        screen.waitFor("Beta recycled")
        scenario.onActivity {
            val rebound = recycler.findViewHolderForAdapterPosition(0) as VaultRowsAdapter.Holder
            assertSame("Exercise the very same recycled widget", old, rebound)
            assertFalse(rebound.button.isActivated)
            assertTrue(rebound.button.performLongClick())
            assertTrue(
                androidx.core.view.ViewCompat.performAccessibilityAction(
                    rebound.button,
                    rebound.copyAction,
                    null,
                ),
            )
            assertEquals(listOf(1L, 1L, 2L, 2L), copied)
        }
    }

    @Test
    fun cursorTimings() {
        org.junit.Assume.assumeTrue(
            androidx.test.platform.app.InstrumentationRegistry.getArguments()
                .getString("benchmarkCursors") == "true",
        )
        for (size in listOf(10, 100, 1000, 10000)) {
            fixture(size)
            val first =
                Vault.commandJson(
                    VaultCommands.search(sort = "name", limit = 50, cacheResults = true),
                )
            val offset = if (size > 50) 50 else 0
            val commands =
                mapOf(
                    false to VaultCommands.search(sort = "name", offset = offset, limit = 50),
                    true to
                        VaultCommands.search(
                            cursor = first.getString("cursor"),
                            offset = offset,
                            limit = 50,
                        ),
                )
            val times = mapOf(false to mutableListOf<Long>(), true to mutableListOf<Long>())
            // Preheat JSON/JNI/JIT paths before measuring even the smallest fixture.
            repeat(150) { Vault.commandJson(commands.getValue(it % 2 == 0)) }
            for (cached in listOf(false, true, true, false)) {
                repeat(5) { Vault.commandJson(commands.getValue(cached)) }
                repeat(9) {
                    val started = SystemClock.elapsedRealtimeNanos()
                    val result = Vault.commandJson(commands.getValue(cached))
                    times.getValue(cached).add(SystemClock.elapsedRealtimeNanos() - started)
                    assertEquals(minOf(50, size - offset), result.getJSONArray("items").length())
                    assertEquals(
                        offset + 1L,
                        result.getJSONArray("items").getJSONObject(0).getLong("id"),
                    )
                }
            }
            Log.i(
                "PM_CURSOR_BENCH",
                JSONObject()
                    .put("size", size)
                    .put("scan_ns", JSONArray(times.getValue(false)))
                    .put("cursor_ns", JSONArray(times.getValue(true)))
                    .toString(),
            )
        }
    }

    @Test
    fun nativePagingTimings() {
        org.junit.Assume.assumeTrue(
            androidx.test.platform.app.InstrumentationRegistry.getArguments()
                .getString("benchmarkLists") == "true",
        )
        for (size in listOf(10, 100, 1000, 10000)) {
            fixture(size)
            val times = mapOf(false to mutableListOf<Long>(), true to mutableListOf())
            val sizes = mutableMapOf<Boolean, Int>()
            for (paged in listOf(false, true, true, false)) {
                val command =
                    VaultCommands.search(
                        sort = "name",
                        limit = if (paged) 50 else null,
                        includeFacets = paged,
                    )
                repeat(5) { Vault.commandJson(command) } // warm both paths outside the timer
                sizes[paged] =
                    Vault.commandJson(command).toString().toByteArray(Charsets.UTF_8).size
                repeat(9) {
                    val start = SystemClock.elapsedRealtimeNanos()
                    val result = Vault.commandJson(command)
                    times.getValue(paged).add(SystemClock.elapsedRealtimeNanos() - start)
                    assertEquals(size, result.getInt("total"))
                    assertEquals(
                        if (paged) minOf(size, 50) else size,
                        result.getJSONArray("items").length(),
                    )
                }
            }
            fun median(values: List<Long>): Double =
                values.sorted().let { (it[8].toDouble() + it[9]) / 2 }
            Log.i(
                "PM_LIST_BENCH",
                JSONObject()
                    .put("size", size)
                    .put("unpaged_ns", median(times.getValue(false)))
                    .put("paged_ns", median(times.getValue(true)))
                    .put("unpaged_samples_ns", JSONArray(times.getValue(false)))
                    .put("paged_samples_ns", JSONArray(times.getValue(true)))
                    .put("unpaged_bytes", sizes.getValue(false))
                    .put("paged_bytes", sizes.getValue(true))
                    .toString(),
            )
        }
    }

    /** A field of the activity's list memory (its filters and cached screen). */
    private fun listField(a: MainActivity, name: String): Any? {
        val memory =
            MainActivity::class.java.getDeclaredField("list").apply { isAccessible = true }.get(a)!!
        return memory.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(memory)
    }
}
