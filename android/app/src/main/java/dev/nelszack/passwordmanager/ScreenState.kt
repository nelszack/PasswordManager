package dev.nelszack.passwordmanager

/**
 * One request to unlock, from the call that asked for it until it completes or is cancelled. Its
 * options belong to this request only, so cancelling an "original password only" unlock never
 * restricts the next ordinary one.
 */
internal class UnlockRequest(
    val done: () -> Unit,
    /** Only the original password or key file may unlock (credential changes, biometric setup). */
    val originalOnly: Boolean,
    autoBiometric: Boolean,
    /**
     * Key material the operation waiting on this unlock will use (a key file chosen before a
     * reauthentication). The request owns it until [takeKey]; [wipeKey] ends it otherwise.
     */
    private var key: ByteArray? = null,
) {
    private var offerBiometric = autoBiometric && !originalOnly

    /** True at most once: the form starts the biometric prompt by itself once per request. */
    fun takeAutoBiometric(): Boolean = offerBiometric.also { offerBiometric = false }

    /** The key, now the caller's to wipe; null once taken or wiped. */
    fun takeKey(): ByteArray? = key.also { key = null }

    /** Wipes the key the request still owns, if any: it was cancelled or abandoned. */
    fun wipeKey() {
        key?.fill(0)
        key = null
    }
}

/**
 * A decision the person submits (save a login, create or use a passkey, save an item). It runs at
 * most once at a time: a second tap while it runs does nothing. A failure makes it [Ready] again
 * for the person to try again; it is never retried by itself.
 */
internal class Submission {
    enum class State {
        Ready,
        Submitting,
        Finished,
    }

    var state = State.Ready
        private set

    val busy
        get() = state == State.Submitting

    /** Starts the submission; false if one is running or already finished. */
    fun begin(): Boolean {
        if (state != State.Ready) return false
        state = State.Submitting
        return true
    }

    fun failed() {
        if (state == State.Submitting) state = State.Ready
    }

    fun finished() {
        state = State.Finished
    }
}

/**
 * Callbacks a page schedules (secret hide timers, search debounce, code refresh). They belong to
 * the page: replacing the page or locking the vault cancels them all together ([dispose]).
 * Main thread only.
 */
internal class PageScope(
    private val post: (Runnable, Long) -> Unit,
    private val remove: (Runnable) -> Unit,
) {
    private val scheduled = linkedSetOf<Runnable>()
    var disposed = false
        private set

    /** Runs [task] after [delayMillis], replacing an earlier schedule of the same task. */
    fun schedule(delayMillis: Long, task: Runnable) {
        if (disposed) return
        remove(task)
        scheduled += task
        post(task, delayMillis)
    }

    fun cancel(task: Runnable) {
        remove(task)
        scheduled -= task
    }

    fun dispose() {
        disposed = true
        scheduled.forEach(remove)
        scheduled.clear()
    }
}

/**
 * A secret shown on request that hides itself after [hideAfterMillis], like the desktop app. The
 * caller draws the secret and then calls [show]; [conceal] draws it hidden again.
 */
internal class Reveal(
    private val scope: PageScope,
    private val hideAfterMillis: Long,
    private val conceal: () -> Unit,
) {
    var isShown = false
        private set

    private val timer = Runnable { hide() }

    fun show() {
        isShown = true
        scope.schedule(hideAfterMillis, timer)
    }

    fun hide() {
        scope.cancel(timer)
        if (!isShown) return
        isShown = false
        conceal()
    }
}
