package dev.nelszack.passwordmanager

import android.app.Application
import android.content.*
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject

object NativeBridge {
    init {
        System.loadLibrary("pm_mobile")
    }

    /** Signals cancellation to work in flight. Never reaches storage, so it is not gated. */
    @JvmStatic external fun invalidate()

    /** One request; the first one in the process fixes the storage root (see [NativeGate]). */
    fun request(context: Context, directory: String, request: String): String {
        NativeGate.pass()
        return call(context, directory, request)
    }

    /**
     * [request] with file content as raw bytes: [data] is the request's content, and the reply
     * holds a 4-byte big-endian JSON length, the JSON reply, then any returned content.
     *
     * [key] is key material (a password's UTF-8 bytes, a key file, biometric material): the only
     * way it reaches Rust. Key material Rust returns comes back as the reply's content. Neither
     * ever becomes a String; callers wipe both arrays.
     */
    fun requestBytes(
        context: Context,
        directory: String,
        request: String,
        data: ByteArray?,
        key: ByteArray? = null,
    ): ByteArray {
        NativeGate.pass()
        return callBytes(context, directory, request, data, key)
    }

    /**
     * The one call that may pass a closed [NativeGate]: an instrumentation runner binding its
     * synthetic storage root before anything else can choose one. Refused once the gate is open.
     */
    internal fun bindStorage(context: Context, directory: String, request: String): String {
        check(NativeGate.closed) { "Storage can be bound only while the native gate is closed" }
        return call(context, directory, request)
    }

    // The JNI entry points (Java_dev_nelszack_passwordmanager_NativeBridge_*), reachable only
    // through the gated functions above.
    @JvmStatic
    private external fun call(context: Context, directory: String, request: String): String

    @JvmStatic
    private external fun callBytes(
        context: Context,
        directory: String,
        request: String,
        data: ByteArray?,
        key: ByteArray?,
    ): ByteArray
}

/**
 * A vault error with Rust's stable [code] (`locked`, `changed`, `wrong_key`, `unreachable` or
 * `error`), so wording is chosen by code rather than by matching message text.
 */
class VaultException(val code: String, message: String) : IllegalStateException(message)

/**
 * A reply with file content, kept in the native reply buffer so it is never copied into a string.
 * Call [wipe] once the content has been written.
 */
class FileReply(val data: Any, private val frame: ByteArray, private val offset: Int) {
    val size
        get() = frame.size - offset

    fun writeTo(out: java.io.OutputStream) = out.write(frame, offset, size)

    fun wipe() = frame.fill(0)

    /** The content as its own array, for the caller to wipe; the reply buffer is wiped now. */
    fun takeBytes(): ByteArray =
        try {
            frame.copyOfRange(offset, frame.size)
        } finally {
            wipe()
        }
}

object Vault {
    const val LOCKED = "dev.nelszack.passwordmanager.LOCKED"
    /**
     * On a [LOCKED] broadcast sent because a session ended, the session that ended. Screens that
     * never showed it ignore the broadcast; one without it (an explicit [lock]) clears every screen.
     */
    const val EXTRA_ENDED_SESSION = "dev.nelszack.passwordmanager.ENDED_SESSION"
    lateinit var context: Context
    /** Screen work. Native calls may run on several threads; Rust serializes vault access. */
    val worker = Executors.newSingleThreadExecutor()
    /**
     * Autofill and credential-provider service requests, including form parsing, so a long screen
     * task never delays Android's fill timeout.
     */
    val services = Executors.newSingleThreadExecutor()
    /** Caller verification that may wait on the network, such as asset-link fetches. */
    val lookups = Executors.newSingleThreadExecutor()
    /** Follow-up syncs, after the caller already has its result. */
    private val syncer = Executors.newSingleThreadExecutor()
    private val syncQueued = AtomicBoolean(false)
    /** Waiting to hear how the next queued sync went; guarded by itself. */
    private val syncReports = mutableListOf<(Result<Any>) -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private val expire = Runnable { lock() }
    private var lastNativeTouch = 0L
    @Volatile private var nativeUnlockSeconds: Long? = null
    private val unlockSeconds
        get() = (nativeUnlockSeconds ?: settings.getLong("unlock_seconds", 300)).coerceIn(15, 86400)
    @Volatile private var nativeClipboardSeconds: Int? = null
    internal val clipboardSeconds
        get() = nativeClipboardSeconds ?: settings.getInt("clipboard_seconds", 30)
    @Volatile private var nativeLeaveSeconds: Long? = null
    /** Seconds the vault stays unlocked after leaving the app; 0 locks at once. */
    internal val leaveLockSeconds
        get() = (nativeLeaveSeconds ?: settings.getLong("leave_lock_seconds", 30)).coerceIn(0, 300)
    // Leaving the app locks without touching the clipboard: a password copied to paste
    // into another app must survive the switch; the clipboard timer clears it.
    private val leaveLock = Runnable { lock(clearClipboard = false) }

    /** Session changes and their fan-out run one at a time, in Rust's reply order. */
    private val sessions =
        SessionTracker(AutofillSession { android.os.SystemClock.elapsedRealtime() }) { change ->
            change.ended?.let { onSessionEnded(it, change.started) }
            if (change.started != null) restartExpire()
        }

    /**
     * A fill was returned to [scope] from [session], which the autofill sheet unlocked: later fills
     * for the same caller and site may reuse it for 5 minutes, and the app's own screens lock first
     * while it lasts. Ignored unless [session] is still the current one.
     */
    internal fun grantAutofill(session: String?, scope: AutofillScope) =
        sessions.grantAutofill(session, scope)

    /** Whether a fill for [scope] may reuse the current session without unlocking again. */
    internal fun autofillAllows(scope: AutofillScope) = sessions.autofillAllows(scope)

    /** Who opened the current session (see [AutofillSession]). */
    internal val unlockedFor
        get() = sessions.unlockedFor

    /** The current session was opened with the original password or key file (Rust says so). */
    val primaryUnlock
        get() = sessions.primary

    /** The unlock session named by the latest reply; null while locked. */
    val session: String?
        get() = sessions.session

    /** The session a screen task started in; its commands are refused in any other. */
    private val taskSession = ThreadLocal<String?>()

    /** Runs [action] so that its [command]s apply only within [expected]. */
    internal fun <T> inSession(expected: String?, action: () -> T): T {
        taskSession.set(expected)
        try {
            return action()
        } finally {
            taskSession.remove()
        }
    }

    private val settings
        get() = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    private fun body(op: String, args: Array<out Pair<String, Any?>>): String {
        val body = JSONObject().put("op", op)
        args.forEach { (key, value) -> if (value != null) body.put(key, value) }
        return body.toString()
    }

    private val directory
        get() = context.filesDir.resolve("vaults").absolutePath

    fun request(op: String, vararg args: Pair<String, Any?>): Any =
        handle(JSONObject(NativeBridge.request(context, directory, body(op, args))))

    /**
     * Runs [op] with [content] (imports, restores, attachments) passed as raw bytes rather than
     * base64 text, and returns any file content (exports, backups, snapshots, attachments) the
     * same way, avoiding large string copies of whole files.
     */
    fun transfer(
        op: String,
        content: ByteArray?,
        vararg args: Pair<String, Any?>,
        key: ByteArray? = null,
    ): FileReply {
        val frame =
            try {
                NativeBridge.requestBytes(context, directory, body(op, args), content, key)
            } finally {
                key?.fill(0)
            }
        try {
            val length = java.nio.ByteBuffer.wrap(frame, 0, 4).int
            val reply = JSONObject(String(frame, 4, length, Charsets.UTF_8))
            return FileReply(handle(reply), frame, 4 + length)
        } catch (error: Throwable) {
            frame.fill(0)
            throw error
        }
    }

    /**
     * Runs [op] with key material: [key] is a password's UTF-8 bytes (see [KeyMaterial]), a key
     * file, or biometric material. It travels only as raw bytes and is wiped once sent.
     */
    fun requestWithKey(op: String, key: ByteArray, vararg args: Pair<String, Any?>): Any {
        val reply = transfer(op, null, *args, key = key)
        reply.wipe()
        return reply.data
    }

    /** Runs [op], whose reply content is key material, and returns its JSON and that material. */
    fun keyReply(op: String, vararg args: Pair<String, Any?>): Pair<JSONObject, ByteArray> {
        val reply = transfer(op, null, *args)
        try {
            return (reply.data as JSONObject) to reply.takeBytes()
        } finally {
            reply.wipe()
        }
    }

    private fun handle(reply: JSONObject): Any {
        // Every reply, failed or not, names the session as it was when Rust numbered the reply;
        // one older than a reply already applied changes nothing.
        sessions.observe(
            reply.optLong("generation", 0L),
            reply.optString("session").takeUnless { reply.isNull("session") || it.isEmpty() },
            if (reply.has("primary")) reply.optBoolean("primary") else null,
        )
        if (!reply.getBoolean("ok")) {
            // A failed sync reply carries the credential notice too.
            credentialNotices.note(reply.opt("notice"))
            throw VaultException(
                reply.optString("code", "error"),
                reply.optString("error", "Vault operation failed"),
            )
        }
        val data = reply.get("data")
        if (data is JSONObject) credentialNotices.note(data.opt("notice"))
        if (data is JSONObject && data.has("unlock_seconds") && data.has("clipboard_seconds")) {
            // Rust validated these against its settings table.
            val seconds = data.getLong("unlock_seconds")
            if (nativeUnlockSeconds != seconds) {
                nativeUnlockSeconds = seconds
                // A locked vault has no idle timer; the next session starts one.
                if (session != null) restartExpire()
            }
            nativeClipboardSeconds = data.getInt("clipboard_seconds")
            if (data.has("leave_lock_seconds"))
                nativeLeaveSeconds = data.getLong("leave_lock_seconds")
        }
        return data
    }

    private fun restartExpire() {
        main.removeCallbacks(expire)
        main.postDelayed(expire, unlockSeconds * 1000L)
    }

    /**
     * The one place a session ends, however it ended: [lock], a native lock from a screen, Rust's
     * own idle expiry, a credential change, or another unlock replacing it. Runs on the thread
     * that saw the reply, under the tracker's lock; the tracker already dropped [ended]'s autofill
     * grant.
     */
    private fun onSessionEnded(ended: String, next: String?) {
        main.removeCallbacks(expire)
        // A pending leave-lock still applies to a session that replaced this one.
        if (next == null) main.removeCallbacks(leaveLock)
        context.sendBroadcast(
            Intent(LOCKED).setPackage(context.packageName).putExtra(EXTRA_ENDED_SESSION, ended)
        )
    }

    fun json(op: String, vararg args: Pair<String, Any?>) = request(op, *args) as JSONObject

    @Volatile private var profiles: Map<String, JSONObject>? = null

    /**
     * Per-type editor labels and suggested custom fields, keyed by item kind. They come from the
     * same Rust table as the desktop editor and never change while the app runs.
     */
    fun itemProfiles(): Map<String, JSONObject> =
        profiles
            ?: (request("item_profiles") as org.json.JSONArray).let { list ->
                (0 until list.length())
                    .map(list::getJSONObject)
                    .associateBy { it.getString("kind") }
                    .also { profiles = it }
            }

    @Volatile private var generator: JSONObject? = null

    /**
     * Password generator limits, defaults and character sets from the same Rust policy as the
     * desktop app, CLI and browser extension. They never change while the app runs.
     */
    fun generatorPolicy(): JSONObject =
        generator ?: json("generator_policy").also { generator = it }

    @Volatile private var mobile: JSONObject? = null

    /**
     * Mobile setting ranges and defaults and file-size limits, from the same Rust table that
     * validates them. They never change while the app runs.
     */
    fun mobilePolicy(): JSONObject = mobile ?: json("mobile_policy").also { mobile = it }

    /** The largest file exchanged with the vault in one transfer. */
    val transferLimit
        get() = mobilePolicy().getInt("transfer_bytes")

    /** The largest single attachment. */
    val attachmentLimit
        get() = mobilePolicy().getInt("attachment_bytes")

    /**
     * Runs a shared vault command built by [VaultCommands]. With [expectedRevision], the command is
     * refused if the item changed since it was read; from a screen task, it is also refused if the
     * vault was locked and unlocked since the task started, as on the desktop. Irreversible
     * commands (purging trash, advancing an HOTP counter) also need [confirmed], set only after the
     * user confirms. A list command given [selected] item IDs also returns, as `selected`, those
     * still active in the same snapshot as the page.
     */
    fun command(
        command: JSONObject,
        expectedRevision: Long? = null,
        confirmed: Boolean = false,
        selected: Collection<Long>? = null,
    ): Any =
        request(
            "vault",
            "command" to command,
            "expected_revision" to expectedRevision,
            "expected_session" to taskSession.get(),
            "confirmed" to confirmed.takeIf { it },
            "selected" to selected?.let { JSONArray(it) },
        )

    fun commandJson(
        command: JSONObject,
        expectedRevision: Long? = null,
        confirmed: Boolean = false,
        selected: Collection<Long>? = null,
    ) = command(command, expectedRevision, confirmed, selected) as JSONObject

    /** Every reply's credential notice, from successful and failed replies alike ([handle]). */
    private val credentialNotices = CredentialNotices()

    /** The pending credential notice, once; report its dialog's end to [credentialNoticeClosed]. */
    fun takeCredentialNotice(): String? = credentialNotices.take()

    /**
     * The dialog showing [notice] closed. A dismissal is recorded in Rust, which stops listing the
     * copies [notice] names; if that fails, a later reply shows it again.
     */
    fun credentialNoticeClosed(notice: String, dismiss: Boolean) {
        credentialNotices.closed(notice, dismiss)
        if (!dismiss) return
        worker.execute {
            runCatching { json("dismiss_credential_notice", "notice" to notice) }
                .onFailure { credentialNotices.undismiss(notice) }
        }
    }

    /**
     * Queues one sync after a change, coalescing changes made while it waits. Rust snapshots the
     * encrypted vault as soon as the sync starts and may finish uploading it after the app locks;
     * anything it would apply still needs the session that saved the change. [report], if given,
     * hears how that sync went, on the sync thread.
     */
    fun queueSync(report: ((Result<Any>) -> Unit)? = null) {
        val server = settings.getString("server", "").orEmpty()
        if (server.isBlank()) return
        if (report != null) synchronized(syncReports) { syncReports += report }
        if (!syncQueued.compareAndSet(false, true)) return
        syncer.execute {
            syncQueued.set(false)
            // Reports added from here on wait for the next sync, which includes their change.
            val reports = synchronized(syncReports) { syncReports.toList().also { syncReports.clear() } }
            val outcome = runCatching {
                request(
                    "sync",
                    "server" to server,
                    "token" to DeviceKeys.token(context),
                    "if_enabled" to true,
                    "background" to true,
                )
            }
            reports.forEach { runCatching { it(outcome) } }
        }
    }

    /**
     * The app went to the background. Locks now, or after the configured delay so a quick switch
     * to another app (to read a code, or paste a password) keeps the screen and any draft. Returns
     * whether the vault stays unlocked for now.
     */
    fun leftApp(): Boolean {
        main.removeCallbacks(leaveLock)
        val seconds = leaveLockSeconds
        if (seconds == 0L) {
            lock(clearClipboard = false)
            return false
        }
        main.postDelayed(leaveLock, seconds * 1000L)
        return true
    }

    /** The app is visible again before the delayed lock ran. */
    fun returnedToApp() {
        main.removeCallbacks(leaveLock)
    }

    /**
     * Locks now: raises the native lock signal so work in flight stops, and queues the lock. The
     * session's end is handled when the lock reply arrives ([onSessionEnded]); the autofill grant
     * and timers are dropped at once, and every screen clears now, including locked screens with a
     * typed password. Explicit locks and screen-off also clear our clipboard copy; leaving the app
     * ([clearClipboard] false) keeps it so it can be pasted elsewhere.
     */
    fun lock(clearClipboard: Boolean = true) {
        main.removeCallbacks(leaveLock)
        main.removeCallbacks(expire)
        if (clearClipboard) SecretClipboard.clearOnLock(context)
        runCatching { NativeBridge.invalidate() }
        sessions.locking()
        worker.execute { runCatching { request("lock") } }
        context.sendBroadcast(Intent(LOCKED).setPackage(context.packageName))
    }

    /** Real use extends the idle timeout; status reads elsewhere never do. Nothing while locked. */
    fun touch() {
        if (session == null) return
        val seconds = unlockSeconds
        restartExpire()
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastNativeTouch > minOf(30000L, seconds * 500L)) {
            lastNativeTouch = now
            worker.execute { runCatching { request("touch") } }
        }
    }
}

class VaultApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        Vault.context = applicationContext
        // Load the fixed Rust policy off the main thread, so screens read it from memory.
        Vault.worker.execute { runCatching { Vault.mobilePolicy() } }
        Vault.worker.execute { runCatching { DeviceKeys.retireLegacy(applicationContext) } }
        val receiver =
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    Vault.lock()
                }
            }
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
    }
}

abstract class SecureActivity : FragmentActivity() {
    /** Bumped when the screen leaves or its session locks: work started before is stale. */
    @Volatile private var generation = 0L
    /** Bumped only when the screen leaves (stopped without a delayed lock, or destroyed). */
    @Volatile private var departures = 0L
    @Volatile private var active = true
    /** Bumped each time the screen leaves view, so callbacks from an earlier visit are stale. */
    @Volatile private var visit = 0L
    /**
     * The session whose content this screen shows (main thread). A session that ends without this
     * screen ever showing it (one the screen ended itself for a fresh unlock) leaves it alone.
     */
    private var renderedSession: String? = null

    /** The session whose content this screen shows; null before it shows any (main thread). */
    protected val shownSession: String?
        get() = renderedSession
    private val lockReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                val ended = intent.getStringExtra(Vault.EXTRA_ENDED_SESSION)
                if (ended == null || ended == renderedSession) sessionGone()
            }
        }
    /** One handler, so callbacks posted through it can also be removed through it. */
    internal val ui = Handler(Looper.getMainLooper())

    /** What this screen showed belongs to a session that ended: clear it (main thread). */
    private fun sessionGone() {
        renderedSession = null
        generation++
        clearSecrets()
        if (lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED))
            onSessionLocked()
    }

    /**
     * This screen gives up what it shows from the current session, so it can end that session
     * itself (a fresh unlock) without being torn down by its own lock. Work in flight is dropped.
     */
    protected fun releaseSession() {
        renderedSession = null
        generation++
        clearSecrets()
    }

    override fun onCreate(state: android.os.Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        ContextCompat.registerReceiver(
            this,
            lockReceiver,
            IntentFilter(Vault.LOCKED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        Vault.touch()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Vault.touch()
    }

    override fun onStart() {
        super.onStart()
        active = true
        Vault.returnedToApp()
    }

    /**
     * Whether this screen shows credential notices. The autofill and passkey sheets leave them
     * pending for the app's own screens.
     */
    protected open val showsCredentialNotices = true

    /**
     * Shows a pending credential notice ([CredentialNotices]) as a dialog: recovery copies open
     * with a password or key file this vault no longer uses. OK dismisses it; closed any other way
     * (the screen went away), it comes back with a later reply. Main thread.
     */
    internal fun showCredentialNotice() {
        if (!showsCredentialNotices || isFinishing || isDestroyed) return
        val notice = Vault.takeCredentialNotice() ?: return
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle("Recovery copies")
            .setMessage(notice)
            .setCancelable(false)
            .setPositiveButton("OK") { _, _ -> Vault.credentialNoticeClosed(notice, dismiss = true) }
            .setOnDismissListener { Vault.credentialNoticeClosed(notice, dismiss = false) }
            .show()
    }

    /**
     * The screen keeps the vault and itself live when stopped: work in flight finishes and is not
     * mistaken for abandoned work (the autofill generate sheet, a completed autofill handoff).
     */
    protected open fun retainVaultOnStop(): Boolean = false

    /**
     * Leaving waits for the configured leave-lock delay. Handoff surfaces shown over another
     * app (the autofill sheet) lock at once instead when left without completing.
     */
    protected open fun delayLockOnLeave(): Boolean = true

    protected open fun uiRevision(): Long = 0L

    protected open fun onWorkStarted() {}

    protected open fun onWorkFinished() {}

    override fun onStop() {
        super.onStop()
        // Rotation and other configuration changes recreate the screen; they are not leaving.
        if (isChangingConfigurations) return
        visit++
        // While the delayed lock waits, the screen stays live: reveal timers still hide
        // secrets, codes keep refreshing, and saves finish (all hidden from screenshots and
        // recents by FLAG_SECURE). The lock broadcast clears everything when it runs.
        if (retainVaultOnStop()) return
        if (delayLockOnLeave()) {
            if (Vault.leftApp()) return
        } else Vault.lock(clearClipboard = false)
        left()
        clearSecrets()
    }

    private fun left() {
        active = false
        generation++
        departures++
    }

    override fun onDestroy() {
        // A screen kept live through the leave-lock delay still ends here: late work is dropped.
        if (!isChangingConfigurations) left()
        ui.removeCallbacksAndMessages(null)
        unregisterReceiver(lockReceiver)
        super.onDestroy()
    }

    protected open fun onSessionLocked() {
        finish()
    }

    protected open fun clearSecrets() {}

    /** Failures appear as a snackbar with the reason; they never block the screen. */
    protected open fun showFailure(error: Throwable) {
        val message = friendlyError(error)
        val root = findViewById<android.view.View>(android.R.id.content)
        if (root == null) {
            android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_LONG).show()
            return
        }
        com.google.android.material.snackbar.Snackbar.make(
                root,
                message,
                com.google.android.material.snackbar.Snackbar.LENGTH_INDEFINITE,
            )
            .setAction("OK") {}
            .apply { (view.findViewById<android.widget.TextView>(com.google.android.material.R.id.snackbar_text))?.maxLines = 6 }
            .show()
    }

    /**
     * Plain-language wording for common vault errors, chosen by Rust's error code; other errors
     * keep their own text.
     */
    internal fun friendlyError(error: Throwable?): String {
        val text = error?.message?.trim().orEmpty()
        return when ((error as? VaultException)?.code) {
            "wrong_key" -> "That password or key file doesn't open this vault. Check it and try again."
            "locked" -> "Your vault locked. Unlock it, then try again."
            "busy" -> "Too many unlock attempts are running. Wait a moment, then try again."
            "changed" -> "This changed since you opened it. Go back, review it, then try again."
            "unreachable" ->
                "The sync server couldn't be reached. Check your connection; your local vault still works."
            else ->
                if (text.isEmpty()) "Something went wrong. Try again."
                else text.replaceFirstChar { it.uppercase() }
        }
    }

    /**
     * What a piece of late work (a task result or a timer) was started against. It may land only
     * while all of it still holds, checked the same way for tasks and callbacks.
     */
    internal inner class Ticket(
        private val acrossVisits: Boolean,
        /**
         * The work itself ends or replaces the session (a fresh unlock's lock, rekey, delete,
         * restore, create). Its result still lands after the screen clears for that session's end;
         * only the screen leaving drops it.
         */
        val changesSession: Boolean = false,
    ) {
        private val generation = this@SecureActivity.generation
        private val departures = this@SecureActivity.departures
        private val revision = uiRevision()
        private val visit = this@SecureActivity.visit
        /** The session current when the work started. */
        val started: String? = Vault.session
        /** The session its commands must run in; none for work that changes the session. */
        val session: String? = if (changesSession) null else started

        /** The screen is still here for this work (it did not leave or lock). Any thread. */
        fun screenHeld() =
            active &&
                (if (changesSession) departures == this@SecureActivity.departures
                else generation == this@SecureActivity.generation)

        /** Same screen, page, visit and session. Any thread. */
        fun current() =
            screenHeld() &&
                (acrossVisits || visit == this@SecureActivity.visit) &&
                (changesSession ||
                    (revision == uiRevision() && (session == null || session == Vault.session)))

        /** [current], and the activity can still show it. Main thread. */
        fun deliverable() =
            current() &&
                !isFinishing &&
                !isDestroyed &&
                lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.CREATED)

        fun countsAsWork() = generation == this@SecureActivity.generation
    }

    /**
     * Wraps a late callback so it runs only while this screen and session are current. By default
     * it must also arrive in the same visit: an authentication result started before leaving the
     * app is dropped. Timers that only hide secrets or refresh codes pass [acrossVisits] so they keep
     * working during the leave-lock delay.
     */
    internal fun <T> sessionCallback(
        onDiscard: () -> Unit = {},
        acrossVisits: Boolean = false,
        action: (T) -> Unit,
    ): (T) -> Unit {
        val ticket = Ticket(acrossVisits)
        return { value ->
            if (!ticket.deliverable()) onDiscard()
            else
                runCatching { action(value) }
                    .onFailure { error ->
                        onDiscard()
                        showFailure(error)
                    }
        }
    }

    internal fun <T> task(action: () -> T, done: (T) -> Unit) = taskDiscarding(action, {}, done)

    /**
     * Like [task] (or [sessionChangingTask] with [changesSession]) for work given key material:
     * [key] is wiped once the work ends, whether it ran, failed, or was dropped unrun.
     */
    internal fun <T> keyTask(
        key: ByteArray,
        action: (ByteArray) -> T,
        changesSession: Boolean = false,
        done: (T) -> Unit,
    ) =
        runTask(
            Vault.worker,
            { action(key) },
            {},
            done,
            changesSession = changesSession,
            cleanup = { key.fill(0) },
        )

    /** Like [task], for work that ends or replaces the session itself (see [Ticket.changesSession]). */
    internal fun <T> sessionChangingTask(action: () -> T, done: (T) -> Unit) =
        runTask(Vault.worker, action, {}, done, changesSession = true)

    protected fun <T> taskDiscarding(action: () -> T, onDiscard: (T) -> Unit, done: (T) -> Unit) =
        runTask(Vault.worker, action, onDiscard, done)

    /** Like [task], on [Vault.lookups], for caller checks that may wait on the network. */
    protected fun <T> lookupTask(action: () -> T, done: (T) -> Unit) =
        runTask(Vault.lookups, action, {}, done)

    private fun <T> runTask(
        executor: java.util.concurrent.Executor,
        action: () -> T,
        onDiscard: (T) -> Unit,
        done: (T) -> Unit,
        changesSession: Boolean = false,
        cleanup: () -> Unit = {},
    ) {
        // Results run on the page they were started for, during the leave-lock delay too.
        val ticket = Ticket(acrossVisits = true, changesSession = changesSession)
        onWorkStarted()
        try {
            executor.execute {
                try {
                    runTaskWork(ticket, action, onDiscard, done)
                } finally {
                    cleanup()
                }
            }
        } catch (error: Throwable) {
            cleanup()
            throw error
        }
    }

    private fun <T> runTaskWork(
        ticket: Ticket,
        action: () -> T,
        onDiscard: (T) -> Unit,
        done: (T) -> Unit,
    ) {
        if (!ticket.current()) {
            ui.post { if (ticket.countsAsWork()) onWorkFinished() }
            return
        }
        // Commands from this task run only within the session the user acted in.
        val result = runCatching { Vault.inSession(ticket.session, action) }
        if (!ticket.screenHeld()) {
            result.getOrNull()?.let(onDiscard)
            // Work that opened a session for a screen that has gone must not leave it open.
            val now = Vault.session
            if (now != null && now != ticket.started) Vault.lock(clearClipboard = false)
            ui.post { if (ticket.countsAsWork()) onWorkFinished() }
            return
        }
        ui.post {
            if (ticket.countsAsWork()) onWorkFinished()
            // The session this screen shows ended and its broadcast has not arrived yet.
            if (renderedSession != null && renderedSession != Vault.session) sessionGone()
            if (ticket.deliverable()) {
                Vault.session?.let { renderedSession = it }
                result.fold({ value ->
                    runCatching { done(value) }.onFailure(::showFailure)
                }) { error ->
                    showFailure(error)
                }
            } else result.getOrNull()?.let(onDiscard)
        }
    }
}
