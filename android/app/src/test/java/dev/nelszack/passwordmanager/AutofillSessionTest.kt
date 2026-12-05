package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class AutofillSessionTest {
    @Test
    fun grantIsCallerAndSiteScopedExpiresAndCanBeRevoked() {
        var now = 1000L
        val session = AutofillSession { now }
        val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", true)
        assertFalse(session.allows(scope))
        session.grant(scope)
        assertTrue(session.allows(scope))
        assertFalse(session.allows(scope.copy(caller = "untrusted.app")))
        assertFalse(session.allows(scope.copy(origin = "https://other.example.com")))
        assertFalse(session.allows(scope.copy(hostnameOnly = false)))
        now += 299999
        assertTrue(session.allows(scope))
        now++
        assertFalse(session.allows(scope))
        session.grant(scope)
        session.endSession()
        assertFalse(session.allows(scope))
    }

    @Test
    fun anAutofillUnlockOutlivesTheReuseWindowUntilTheSessionEnds() {
        var now = 0L
        val session = AutofillSession { now }
        val scope = AutofillScope("com.android.chrome", "https://accounts.example.com", false)
        assertEquals(UnlockedFor.App, session.unlockedFor)
        session.grant(scope)
        assertEquals(UnlockedFor.Autofill, session.unlockedFor)
        // A fill request after the window used to clear the grant, so the app then opened the
        // autofill-only session without locking first.
        now += 10 * 60 * 1000L
        assertFalse(session.allows(scope))
        assertEquals(UnlockedFor.Autofill, session.unlockedFor)
        session.endSession()
        assertEquals(UnlockedFor.App, session.unlockedFor)
    }
}
