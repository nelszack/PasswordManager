package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class SessionTrackerTest {
    @Test
    fun everyWayASessionEndsIsSeenFromTheReply() {
        val tracker = SessionTracker()
        assertFalse(tracker.observe(null, false).changed)
        assertEquals(SessionTracker.Change(null, "a"), tracker.observe("a", true))
        assertTrue(tracker.primary)
        assertFalse(tracker.observe("a", true).changed)
        // Rust's idle expiry, a native-only lock or a rekey that locked: the next reply has none.
        assertEquals(SessionTracker.Change("a", null), tracker.observe(null, false))
        assertNull(tracker.session)
        assertFalse(tracker.primary)
        // Another unlock replacing an open session ends the old one too.
        tracker.observe("b", false)
        assertEquals(SessionTracker.Change("b", "c"), tracker.observe("c", false))
    }

    @Test
    fun primaryFollowsRustNotTheOperationName() {
        val tracker = SessionTracker()
        tracker.observe("a", true)
        // A failed rekey or delete keeps the session; it no longer drops primary by itself.
        assertFalse(tracker.observe("a", true).changed)
        assertTrue(tracker.primary)
        tracker.observe(null, false)
        tracker.observe("b", false)
        assertFalse(tracker.primary)
    }

    @Test
    fun aReplyWithoutPrimaryKeepsItForTheSameSessionOnly() {
        val tracker = SessionTracker()
        tracker.observe("a", true)
        tracker.observe("a", null)
        assertTrue(tracker.primary)
        tracker.observe("b", null)
        assertFalse(tracker.primary)
    }
}
