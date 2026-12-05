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
 * What the autofill sheet leaves behind; no vault keys or secrets. It holds two separate facts:
 * - [allows]: a later fill for the same caller and site may skip a second unlock, for 5 minutes.
 * - [unlockedFor]: the session was opened for autofill. This does not expire with the 5-minute
 *   reuse window; it lasts until the session ends ([endSession]). So an app screen opened after
 *   the window has passed still locks first, by design, instead of showing a vault that only the
 *   autofill sheet unlocked.
 */
internal class AutofillSession(private val clock: () -> Long) {
    private var scope: AutofillScope? = null
    private var deadline = 0L

    @get:Synchronized
    var unlockedFor = UnlockedFor.App
        private set

    /** A fill was returned to [value]'s caller and site from a session the sheet unlocked. */
    @Synchronized
    fun grant(value: AutofillScope) {
        scope = value
        deadline = clock() + 5 * 60 * 1000L
        unlockedFor = UnlockedFor.Autofill
    }

    /** Whether a fill for [value] may reuse the unlock; expiry ends reuse, not [unlockedFor]. */
    @Synchronized
    fun allows(value: AutofillScope): Boolean {
        if (clock() >= deadline) {
            scope = null
            deadline = 0
        }
        return scope == value
    }

    /** The session ended (locked or replaced): nothing carries over to the next one. */
    @Synchronized
    fun endSession() {
        scope = null
        deadline = 0
        unlockedFor = UnlockedFor.App
    }
}
