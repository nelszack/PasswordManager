package dev.nelszack.passwordmanager

/**
 * The unlock session named by the latest native reply, and whether it was opened with the
 * original password or key file. Every reply carries both (`session`, `primary`), so this follows
 * Rust instead of guessing from operation names: a lock, an idle expiry Rust applied by itself, a
 * failed rekey that still locked, or an unlock that replaced another session are all seen the same
 * way, as a change of session.
 *
 * Replies from several threads can be processed slightly out of order. The latest one wins, so a
 * rare stale reply can only report a session as ended early (screens clear and the next reply
 * restores it); it can never keep an ended session alive past a newer reply.
 */
internal class SessionTracker {
    /** What one reply changed: the session that ended (if any) and the one that began (if any). */
    data class Change(val ended: String?, val started: String?) {
        val changed
            get() = ended != null || started != null
    }

    @Volatile
    var session: String? = null
        private set

    @Volatile
    var primary = false
        private set

    /**
     * Records a reply's session. [reportedPrimary] is null when the reply has no `primary` field
     * (an older native library): the current value is kept for the same session, and a new session
     * is never assumed to be primary.
     */
    @Synchronized
    fun observe(reported: String?, reportedPrimary: Boolean?): Change {
        val previous = session
        if (reported == previous) {
            if (reported != null && reportedPrimary != null) primary = reportedPrimary
            return Change(null, null)
        }
        session = reported
        primary = reported != null && reportedPrimary == true
        return Change(previous, reported)
    }
}
