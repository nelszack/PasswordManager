package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class AutofillSessionTest {
    @Test
    fun grantIsCallerAndSiteScopedExpiresAndCanBeRevoked() {
        var now = 1000L
        val session = AutofillSession { now }
        val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", true)
        assertFalse(session.allows("s", scope))
        session.grant("s", scope)
        assertTrue(session.allows("s", scope))
        assertFalse(session.allows("s", scope.copy(caller = "untrusted.app")))
        assertFalse(session.allows("s", scope.copy(origin = "https://other.example.com")))
        assertFalse(session.allows("s", scope.copy(hostnameOnly = false)))
        now += 299999
        assertTrue(session.allows("s", scope))
        now++
        assertFalse(session.allows("s", scope))
        session.grant("s", scope)
        session.endSession("s")
        assertFalse(session.allows("s", scope))
        session.grant("s", scope)
        session.clear()
        assertFalse(session.allows("s", scope))
    }

    @Test
    fun anAutofillUnlockOutlivesTheReuseWindowUntilTheSessionEnds() {
        var now = 0L
        val session = AutofillSession { now }
        val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", false)
        assertEquals(UnlockedFor.App, session.unlockedFor("s"))
        session.grant("s", scope)
        assertEquals(UnlockedFor.Autofill, session.unlockedFor("s"))
        // A fill request after the window used to clear the grant, so the app then opened the
        // autofill-only session without locking first.
        now += 10 * 60 * 1000L
        assertFalse(session.allows("s", scope))
        assertEquals(UnlockedFor.Autofill, session.unlockedFor("s"))
        session.endSession("s")
        assertEquals(UnlockedFor.App, session.unlockedFor("s"))
    }

    @Test
    fun aGrantIsForOneSessionAndOnlyItsOwnEndClearsIt() {
        val session = AutofillSession { 0L }
        val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", true)
        session.grant("b", scope)
        // Another session never inherits the grant.
        assertFalse(session.allows("c", scope))
        assertFalse(session.allows(null, scope))
        assertEquals(UnlockedFor.App, session.unlockedFor("c"))
        assertEquals(UnlockedFor.App, session.unlockedFor(null))
        // Ending session A (reported late) cannot clear or downgrade B's grant.
        session.endSession("a")
        assertTrue(session.allows("b", scope))
        assertEquals(UnlockedFor.Autofill, session.unlockedFor("b"))
    }
}
