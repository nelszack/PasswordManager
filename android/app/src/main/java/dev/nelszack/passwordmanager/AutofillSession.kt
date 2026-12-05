package dev.nelszack.passwordmanager

internal data class AutofillScope(val caller: String, val origin: String, val hostnameOnly: Boolean)

/** Who opened the current unlock session. */
internal enum class UnlockedFor {
    /** The app itself, or nothing yet. */
    App,
    /** The autofill sheet: the app's own screens must lock and unlock again first. */
    Autofill,
}

/**
 * What the autofill sheet leaves behind; no vault keys or secrets. It belongs to one unlock
 * session (the one the sheet filled from) and holds two separate facts about it:
 * - [allows]: a later fill for the same caller and site may skip a second unlock, for 5 minutes.
 * - [unlockedFor]: the session was opened for autofill. This does not expire with the 5-minute
 *   reuse window; it lasts until that session ends ([endSession]). So an app screen opened after
 *   the window has passed still locks first, by design, instead of showing a vault that only the
 *   autofill sheet unlocked.
 *
 * Every question names the session it is asked about, so a grant never applies to another
 * session, and the end of another session never clears it.
 */
internal class AutofillSession(private val clock: () -> Long) {
    /** The session the grant belongs to; null when there is none. */
    private var owner: String? = null
    private var scope: AutofillScope? = null
    private var deadline = 0L

    /** A fill was returned to [value]'s caller and site from [session], which the sheet unlocked. */
    @Synchronized
    fun grant(session: String, value: AutofillScope) {
        owner = session
        scope = value
        deadline = clock() + 5 * 60 * 1000L
    }

    /**
     * Whether a fill for [value] in [session] may reuse the unlock; expiry ends reuse, not
     * [unlockedFor].
     */
    @Synchronized
    fun allows(session: String?, value: AutofillScope): Boolean {
        if (clock() >= deadline) {
            scope = null
            deadline = 0
        }
        return session != null && session == owner && scope == value
    }

    @Synchronized
    fun unlockedFor(session: String?): UnlockedFor =
        if (session != null && session == owner) UnlockedFor.Autofill else UnlockedFor.App

    /** [ended] is over: if the grant was for it, nothing carries over to the next session. */
    @Synchronized
    fun endSession(ended: String) {
        if (ended == owner) clear()
    }

    /** Drops the grant whatever session it was for (an explicit lock ends every session). */
    @Synchronized
    fun clear() {
        owner = null
        scope = null
        deadline = 0
    }
}
