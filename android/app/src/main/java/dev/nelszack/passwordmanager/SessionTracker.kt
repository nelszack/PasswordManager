package dev.nelszack.passwordmanager

/**
 * The unlock session named by the newest native reply, whether it was opened with the original
 * password or key file, and the autofill grant that belongs to it. Every reply carries `session`,
 * `primary` and `generation`, so this follows Rust instead of guessing from operation names: a
 * lock, an idle expiry Rust applied by itself, a failed rekey that still locked, or an unlock that
 * replaced another session are all seen the same way, as a change of session.
 *
 * Replies from several threads reach here in any order. Rust numbers each reply (`generation`)
 * while reading its session, so a reply older than one already applied is ignored: a reply built
 * while locked that arrives after a newer unlock cannot report that newer session as ended.
 *
 * Applying a reply, the autofill grant and [onChange] (the session-ended fan-out) all run under
 * this tracker's lock, so changes are seen one at a time, in generation order, and a grant can
 * only be given to the session that is current.
 */
internal class SessionTracker(
    private val autofill: AutofillSession = AutofillSession { 0L },
    private val onChange: (Change) -> Unit = {},
) {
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

    /** The generation of the newest reply applied; Rust's first reply is 1. */
    private var applied = 0L

    /**
     * Records a reply's session, unless a newer reply was already applied ([generation] not above
     * it), which changes nothing. [reportedPrimary] is null when the reply has no `primary` field:
     * the current value is kept for the same session, and a new session is never assumed to be
     * primary. A session that ends takes its autofill grant with it; then [onChange] runs.
     */
    @Synchronized
    fun observe(generation: Long, reported: String?, reportedPrimary: Boolean?): Change {
        if (generation <= applied) return Change(null, null)
        applied = generation
        val previous = session
        if (reported == previous) {
            if (reported != null && reportedPrimary != null) primary = reportedPrimary
            return Change(null, null)
        }
        session = reported
        primary = reported != null && reportedPrimary == true
        val change = Change(previous, reported)
        previous?.let(autofill::endSession)
        onChange(change)
        return change
    }

    /**
     * A fill was returned to [scope] from [session], which the autofill sheet unlocked. Recorded
     * only while [session] is still current, so a session that already ended leaves nothing behind.
     */
    @Synchronized
    fun grantAutofill(session: String?, scope: AutofillScope) {
        if (session != null && session == this.session) autofill.grant(session, scope)
    }

    /** Whether a fill for [scope] may reuse the current session without unlocking again. */
    @Synchronized fun autofillAllows(scope: AutofillScope) = autofill.allows(session, scope)

    /** Who opened the current session. */
    val unlockedFor: UnlockedFor
        @Synchronized get() = autofill.unlockedFor(session)

    /** An explicit lock ends whatever session is open: no grant survives it. */
    @Synchronized fun locking() = autofill.clear()
}
