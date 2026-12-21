package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class CredentialNoticesTest {
    /** Stands in for `JSONObject.NULL`, which `opt` returns for a JSON null. */
    private val jsonNull = Any()

    @Test
    fun onlyRealTextIsANoticeAndNothingElseReplacesAPendingOne() {
        val notices = CredentialNotices()
        // An ordinary sync reply: "notice": null, or no field at all.
        notices.note(jsonNull)
        notices.note(null)
        notices.note("")
        notices.note("  ")
        assertNull("no spurious \"null\" dialog", notices.take())

        notices.note("Unlock with the other device's password.")
        // Quiet syncs before the notice is shown keep it.
        notices.note(jsonNull)
        notices.note(null)
        notices.note("Unlock with the other device's password.")
        assertEquals("Unlock with the other device's password.", notices.take())
        assertNull("shown once", notices.take())
    }

    @Test
    fun aSecondNoticeIsAddedNotLost() {
        val notices = CredentialNotices()
        notices.note("First change.")
        notices.note("Second change.")
        assertEquals("First change.\n\nSecond change.", notices.take())
    }
}
