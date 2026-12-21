package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class CredentialNoticesTest {
    /** Stands in for `JSONObject.NULL`, which `opt` returns for a JSON null. */
    private val jsonNull = Any()

    @Test
    fun onlyRealTextIsANoticeAndNothingElseReplacesAPendingOne() {
        val notices = CredentialNotices()
        // An ordinary reply: "notice": null, or no field at all.
        notices.note(jsonNull)
        notices.note(null)
        notices.note("")
        notices.note("  ")
        assertNull("no spurious \"null\" dialog", notices.take())

        notices.note("Copy A opens with an earlier password.")
        notices.note(jsonNull)
        notices.note(null)
        assertEquals("Copy A opens with an earlier password.", notices.take())
        assertNull("shown once", notices.take())
    }

    @Test
    fun aNewerNoticeReplacesThePendingOne() {
        val notices = CredentialNotices()
        notices.note("Copy A.")
        notices.note("Copies A and B.")
        assertEquals("Copies A and B.", notices.take())
    }

    /**
     * Every sync reply repeats the notice until it is dismissed: replies in flight while it shows,
     * or after the person dismissed it, do not show it again; one closed without dismissing, or
     * whose dismissal failed, comes back.
     */
    @Test
    fun aNoticeShowsAgainUntilDismissed() {
        val notices = CredentialNotices()
        notices.note("Copy A.")
        val shown = notices.take()!!
        notices.note("Copy A.")
        assertNull("already showing", notices.take())
        notices.closed(shown, dismiss = false)
        notices.note("Copy A.")
        assertEquals("not dismissed: shown again", "Copy A.", notices.take())
        notices.closed(shown, dismiss = true)
        notices.note("Copy A.")
        assertNull("dismissed", notices.take())
        notices.note("Copies A and B.")
        assertEquals("a new copy is announced", "Copies A and B.", notices.take())
        notices.undismiss(shown)
        notices.note("Copy A.")
        assertEquals("the dismissal failed", "Copy A.", notices.take())
    }
}
