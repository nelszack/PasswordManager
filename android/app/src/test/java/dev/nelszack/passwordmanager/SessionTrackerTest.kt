package dev.nelszack.passwordmanager

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class SessionTrackerTest {
    private val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", true)

    /** Numbers replies as Rust does, one generation per reply. */
    private class Replies(val tracker: SessionTracker) {
        var generation = 0L

        fun next(session: String?, primary: Boolean? = false) =
            tracker.observe(++generation, session, primary)
    }

    @Test
    fun everyWayASessionEndsIsSeenFromTheReply() {
        val replies = Replies(SessionTracker())
        val tracker = replies.tracker
        assertFalse(replies.next(null).changed)
        assertEquals(SessionTracker.Change(null, "a"), replies.next("a", true))
        assertTrue(tracker.primary)
        assertFalse(replies.next("a", true).changed)
        // Rust's idle expiry, a native-only lock or a rekey that locked: the next reply has none.
        assertEquals(SessionTracker.Change("a", null), replies.next(null))
        assertNull(tracker.session)
        assertFalse(tracker.primary)
        // Another unlock replacing an open session ends the old one too.
        replies.next("b")
        assertEquals(SessionTracker.Change("b", "c"), replies.next("c"))
    }

    @Test
    fun primaryFollowsRustNotTheOperationName() {
        val replies = Replies(SessionTracker())
        replies.next("a", true)
        // A failed rekey or delete keeps the session; it no longer drops primary by itself.
        assertFalse(replies.next("a", true).changed)
        assertTrue(replies.tracker.primary)
        replies.next(null)
        replies.next("b")
        assertFalse(replies.tracker.primary)
    }

    @Test
    fun aReplyWithoutPrimaryKeepsItForTheSameSessionOnly() {
        val replies = Replies(SessionTracker())
        replies.next("a", true)
        replies.next("a", null)
        assertTrue(replies.tracker.primary)
        replies.next("b", null)
        assertFalse(replies.tracker.primary)
    }

    @Test
    fun aStaleLockedReplyCannotEndTheAutofillSessionThatReplacedIt() {
        val ended = mutableListOf<String>()
        val tracker = SessionTracker(AutofillSession { 0L }) { change -> change.ended?.let(ended::add) }
        // A background sync's reply is built while the vault is locked (generation 1) but is
        // processed late. Meanwhile the autofill sheet unlocks session B (generation 2), fills,
        // and grants reuse for B.
        tracker.observe(2, "B", false)
        tracker.grantAutofill("B", scope)
        assertEquals(UnlockedFor.Autofill, tracker.unlockedFor)
        // The stale locked reply used to report B ended: the grant was dropped and the app
        // screens opened B, still unlocked in Rust, without unlocking again.
        assertFalse(tracker.observe(1, null, false).changed)
        assertEquals("B", tracker.session)
        assertEquals(UnlockedFor.Autofill, tracker.unlockedFor)
        assertTrue(tracker.autofillAllows(scope))
        assertEquals(emptyList<String>(), ended)
        // A stale reply naming an older session is ignored the same way.
        assertFalse(tracker.observe(2, "A", false).changed)
        assertEquals(UnlockedFor.Autofill, tracker.unlockedFor)
        // A newer reply that really ends B does drop the grant.
        assertEquals(SessionTracker.Change("B", null), tracker.observe(3, null, false))
        assertEquals(UnlockedFor.App, tracker.unlockedFor)
        assertFalse(tracker.autofillAllows(scope))
        assertEquals(listOf("B"), ended)
    }

    @Test
    fun aGrantBelongsToTheSessionItWasGivenIn() {
        val replies = Replies(SessionTracker(AutofillSession { 0L }))
        val tracker = replies.tracker
        replies.next("A")
        // The fill finished after A ended: nothing is recorded for a session that is gone.
        replies.next(null)
        tracker.grantAutofill("A", scope)
        replies.next("C")
        assertEquals(UnlockedFor.App, tracker.unlockedFor)
        assertFalse(tracker.autofillAllows(scope))
        // A grant for the current session holds until that session ends.
        tracker.grantAutofill("C", scope)
        assertEquals(UnlockedFor.Autofill, tracker.unlockedFor)
        replies.next("D")
        assertEquals(UnlockedFor.App, tracker.unlockedFor)
        assertFalse(tracker.autofillAllows(scope))
        // An explicit lock drops the grant at once, before its reply arrives.
        tracker.grantAutofill("D", scope)
        tracker.locking()
        assertEquals(UnlockedFor.App, tracker.unlockedFor)
    }

    @Test
    fun repliesFromManyThreadsApplyInGenerationOrderOneAtATime() {
        val changes = mutableListOf<SessionTracker.Change>()
        var inside = 0
        var overlapped = false
        val tracker =
            SessionTracker { change ->
                if (++inside > 1) overlapped = true
                changes += change
                Thread.yield()
                inside--
            }
        // Generation n reports session "s<n/10>" or, every fifth reply, locked.
        fun sessionAt(generation: Long) = if (generation % 5 == 0L) null else "s${generation / 10}"
        val generations = (1L..2000L).shuffled(kotlin.random.Random(7))
        val pool = Executors.newFixedThreadPool(8)
        val start = CountDownLatch(1)
        generations.chunked(250).forEach { chunk ->
            pool.execute {
                start.await()
                chunk.forEach { tracker.observe(it, sessionAt(it), false) }
            }
        }
        start.countDown()
        pool.shutdown()
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS))
        assertFalse(overlapped)
        // The newest reply wins, whatever order the threads ran in.
        assertEquals(sessionAt(2000), tracker.session)
        // Each change starts from where the one before it left off.
        var current: String? = null
        for (change in changes) {
            assertEquals(current, change.ended)
            current = change.started
        }
        assertEquals(tracker.session, current)
    }
}
