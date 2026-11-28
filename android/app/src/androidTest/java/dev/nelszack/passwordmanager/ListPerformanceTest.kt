package dev.nelszack.passwordmanager

import android.os.SystemClock
import android.util.Log
import android.widget.Button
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
        val key = Vault.json("new_key_file").getString("data")
        Vault.json("create_key", "key_file" to key)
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
    fun pagesReuseRowsAndRestartWhenTheVaultChanges() {
        vault.requireUnlocked()
        fixture(120)
        Vault.command(VaultCommands.addTags(120, listOf("Beyond first page")))
        val page =
            Vault.commandJson(VaultCommands.search(sort = "name", limit = 50, includeFacets = true))
        assertEquals(120, page.getInt("total"))
        assertEquals(50, page.getJSONArray("items").length())
        assertTrue(
            page
                .getJSONObject("facets")
                .getJSONArray("tags")
                .toString()
                .contains("Beyond first page"),
        )
        val scenario = vault.launch(MobileRedesignFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        screen.waitFor("120 items in your vault")
        var original: Button? = null
        scenario.onActivity { a ->
            original =
                screen.views(a.window.decorView).filterIsInstance<Button>().first {
                    screen.matches(it, "Account 00001")
                }
        }
        screen.input("Search your vault", "Account 00001")
        screen.waitFor("1 item found")
        scenario.onActivity { a ->
            assertSame(
                original,
                screen.views(a.window.decorView).filterIsInstance<Button>().first {
                    screen.matches(it, "Account 00001")
                },
            )
        }
        screen.input("Search your vault", "Account 00002")
        screen.input("Search your vault", "Account 00003")
        screen.waitFor("Account 00003")
        screen.input("Search your vault", "")
        screen.waitFor("120 items in your vault")
        // Change the snapshot between pages. The old continuation must restart.
        Vault.command(VaultCommands.delete(60))
        screen.click("Show 50 more of 70")
        screen.waitFor("119 items in your vault")
        screen.click("Show 50 more of 69")
        screen.waitFor("Account 00101")
        scenario.onActivity { a ->
            val names =
                screen
                    .views(a.window.decorView)
                    .filterIsInstance<Button>()
                    .map { it.text.toString().lineSequence().first() }
                    .filter { it.startsWith("Account ") }
            assertEquals(100, names.size)
            assertEquals(names.size, names.toSet().size)
            assertFalse(names.contains("Account 00060"))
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
}
