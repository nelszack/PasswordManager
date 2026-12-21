package dev.nelszack.passwordmanager

import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.*
import androidx.core.view.ViewCompat
import org.json.JSONArray

abstract class VaultActivity : SecureActivity() {
    override fun onStart() {
        super.onStart()
        // A background sync may have changed which credentials open the vault.
        showCredentialNotice()
    }

    override fun showFailure(error: Throwable) {
        super.showFailure(error)
        // A failed sync or resolution may still report a credential change that committed.
        showCredentialNotice()
    }

    protected lateinit var layout: LinearLayout
    protected open val modernUi = false
    /** Material fields and buttons; the compact autofill sheet uses them without the app scaffold. */
    protected open val materialWidgets: Boolean
        get() = modernUi
    @Volatile private var screenRevision = 0L

    override fun uiRevision() = screenRevision

    protected open fun onPageChanged(title: String) {}

    private var picked: ((ByteArray) -> Unit)? = null
    /** The latest unlock that owns key material (see [unlockWithKey]); wiped when it ends. */
    private var keyedUnlock: UnlockRequest? = null
    private var pickedLimit = 1024 * 1024
    /** The unlock the form on screen belongs to; cleared on cancel, completion and page changes. */
    private var pendingUnlock: UnlockRequest? = null

    /** Callbacks the current page scheduled; cancelled when the page is replaced or locks. */
    internal var pageScope = newPageScope()
        private set

    private fun newPageScope() =
        PageScope({ task, delay -> ui.postDelayed(task, delay) }, ui::removeCallbacks)

    private fun replacePageScope() {
        pageScope.dispose()
        pageScope = newPageScope()
    }

    /**
     * Whether this screen may use a session the autofill sheet opened. Only the sheet itself
     * may; the app's own screens lock and unlock again first.
     */
    protected open fun acceptsAutofillUnlock() = false

    /** Cancel on the unlock form; screens inside the app return instead of closing. */
    protected open fun onUnlockCancelled() {
        setResult(RESULT_CANCELED)
        finish()
    }

    protected open fun contentScroller(): ScrollView = ScrollView(this)

    internal val settings
        get() = getSharedPreferences("settings", MODE_PRIVATE)

    internal var selectedVault: String
        get() = settings.getString("vault", "").orEmpty()
        set(value) {
            settings.edit().putString("vault", value).apply()
        }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        layout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                // Density-independent padding, so the sheet looks the same on every screen.
                val side = MobileUi.dp(this@VaultActivity, 20)
                setPadding(side, MobileUi.dp(this@VaultActivity, 16), side, MobileUi.dp(this@VaultActivity, 16))
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            }
        setContentView(contentScroller().apply { addView(layout) })
    }

    internal fun page(title: String) {
        screenRevision++
        replacePageScope()
        // Leaving an unlock form abandons it, with any key it holds.
        pendingUnlock?.wipeKey()
        pendingUnlock = null
        layout.removeAllViews()
        if (modernUi) {
            onPageChanged(title)
            layout.requestFocus()
            ViewCompat.setAccessibilityPaneTitle(layout, title)
        } else label(title, 24f)
    }

    internal fun label(value: String, size: Float = 16f): TextView {
        if (materialWidgets)
            return MobileUi.text(this, value, size, muted = size < 18f, bold = size >= 18f).apply {
                layoutParams = MobileUi.margins(this@VaultActivity, 12)
                this@VaultActivity.layout.addView(this)
            }
        return TextView(this).apply {
            text = value
            textSize = size
            setPadding(0, 12, 0, 12)
            this@VaultActivity.layout.addView(this)
        }
    }

    internal fun button(title: String, action: () -> Unit): Button {
        if (materialWidgets)
            return MobileUi.button(
                    this,
                    title,
                    danger =
                        listOf("Delete", "Permanently", "Empty trash", "Remove ").any {
                            title.startsWith(it)
                        },
                ) {
                    guarded(action)
                }
                .also(layout::addView)
        return Button(this).apply {
            text = title
            setOnClickListener { guarded(action) }
            this@VaultActivity.layout.addView(this)
        }
    }

    internal fun edit(hint: String, value: String = "", secret: Boolean = false): EditText {
        if (materialWidgets) return MobileUi.field(this, layout, hint, value, secret)
        val input =
            if (secret) MobileUi.secretInput(this, material = false)
            else
                EditText(this).apply {
                    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                }
        return input.apply {
            this.hint = hint
            setText(value)
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            this@VaultActivity.layout.addView(this)
        }
    }

    protected fun guarded(action: () -> Unit) {
        runCatching(action).onFailure(::showFailure)
    }

    protected fun biometricStatusText(vault: String): String =
        if (DeviceKeys.enabled(this, vault)) "Biometric unlock: Enabled on this device"
        else "Biometric unlock: Disabled on this device"

    /** Unlocks again with the original password or key file only (never biometrics). */
    internal fun unlockOriginal(done: () -> Unit) {
        unlock(done, fresh = true, originalOnly = true)
    }

    /**
     * [unlock] for an operation that already has its key material, such as a key file chosen
     * before reauthenticating. The unlock request owns [key] across its own lock and form, and
     * hands it to [done], which must wipe it; cancelling, leaving the form, a lock, or closing the
     * screen wipes it instead.
     */
    internal fun unlockWithKey(
        key: ByteArray,
        fresh: Boolean = false,
        originalOnly: Boolean = false,
        done: (ByteArray) -> Unit,
    ) {
        lateinit var request: UnlockRequest
        request =
            unlock(
                { done(checkNotNull(request.takeKey()) { "Choose the key file again" }) },
                fresh = fresh,
                originalOnly = originalOnly,
                key = key,
            )
    }

    /**
     * Runs [done] once the vault is unlocked, showing the unlock form if needed. [fresh] locks
     * first, so this screen unlocks a session of its own; [autoBiometric] lets the form start the
     * biometric prompt by itself once; [originalOnly] refuses biometrics.
     */
    internal fun unlock(
        done: () -> Unit,
        fresh: Boolean = false,
        autoBiometric: Boolean = false,
        originalOnly: Boolean = false,
        key: ByteArray? = null,
    ): UnlockRequest {
        val request = UnlockRequest(done, originalOnly, autoBiometric, key)
        val relock =
            fresh ||
                (!acceptsAutofillUnlock() &&
                    Vault.unlockedFor == UnlockedFor.Autofill)
        val after: (Boolean) -> Unit = { unlocked ->
            if (unlocked) complete(request) else unlockForm(request)
        }
        if (relock) {
            // This screen ends the session itself; its own lock must not tear it down. Clearing
            // the screen for it wipes keys held by earlier requests, never this one's.
            releaseSession()
        }
        if (key != null) {
            keyedUnlock?.wipeKey()
            keyedUnlock = request
        }
        if (relock) {
            sessionChangingTask(
                {
                    Vault.request("lock")
                    Vault.json("status").getBoolean("unlocked")
                },
                after,
            )
        } else task({ Vault.json("status").getBoolean("unlocked") }, after)
        return request
    }

    private fun complete(request: UnlockRequest) {
        if (pendingUnlock === request) pendingUnlock = null
        request.done()
    }

    private fun unlockForm(request: UnlockRequest) {
        task({ Vault.request("vaults") as JSONArray }) { vaults ->
            // Showing this request's form again keeps its key.
            if (pendingUnlock === request) pendingUnlock = null
            page("Unlock vault")
            pendingUnlock = request
            if (request.originalOnly)
                label("Use your original password or key file for this operation.")
            if (vaults.length() == 0) {
                label("Open Password Manager and import or download your encrypted vault first.")
                button("Open vault manager") {
                    startActivity(Intent(this, MainActivity::class.java))
                    finish()
                }
                return@task
            }
            val names = (0 until vaults.length()).map { vaults.getString(it) }
            val labels = names.map { VaultNames.label(this, it, names) }
            val spinner =
                Spinner(this).apply {
                    adapter =
                        ArrayAdapter(
                            this@VaultActivity,
                            android.R.layout.simple_spinner_dropdown_item,
                            labels,
                        )
                    contentDescription = "Vault to unlock"
                    minimumHeight = (resources.displayMetrics.density * 48).toInt()
                    setSelection(names.indexOf(selectedVault).coerceAtLeast(0))
                }
            // With one vault, name it instead of offering a choice.
            if (names.size == 1) label(labels[0], 20f) else layout.addView(spinner)
            val biometricStatus = label("")
            val password = edit("Master password", secret = true)
            fun chosen() = names[spinner.selectedItemPosition].also { selectedVault = it }
            val unlockWithPassword = {
                val name = chosen()
                keyTask(KeyMaterial.take(password), {
                    Vault.requestWithKey("unlock", it, "vault" to name, "credential" to "password")
                }) {
                    complete(request)
                }
            }
            // The keyboard's Done key unlocks, like the button.
            password.imeOptions =
                password.imeOptions or android.view.inputmethod.EditorInfo.IME_ACTION_DONE
            password.setOnEditorActionListener { _, action, _ ->
                if (action == android.view.inputmethod.EditorInfo.IME_ACTION_DONE &&
                        password.text.isNotEmpty()) {
                    guarded(unlockWithPassword)
                    true
                } else false
            }
            button("Unlock with password") { unlockWithPassword() }
            button("Unlock with key file") {
                val name = chosen()
                pickFile { bytes ->
                    keyTask(bytes, {
                        Vault.requestWithKey(
                            "unlock",
                            it,
                            "vault" to name,
                            "credential" to "key_file",
                        )
                    }) {
                        complete(request)
                    }
                }
            }
            val biometricUnlock =
                button("Unlock with biometrics") {
                    val name = chosen()
                    DeviceKeys.unlock(this, name) { material ->
                        keyTask(material, {
                            Vault.requestWithKey("biometric_unlock", it, "vault" to name)
                        }) {
                            complete(request)
                        }
                    }
                }
            fun refreshBiometricStatus() {
                val name = names[spinner.selectedItemPosition]
                biometricStatus.text = biometricStatusText(name)
                biometricUnlock.isEnabled = !request.originalOnly && DeviceKeys.enabled(this, name)
            }
            spinner.onItemSelectedListener =
                object : AdapterView.OnItemSelectedListener {
                    override fun onItemSelected(
                        parent: AdapterView<*>?,
                        view: View?,
                        position: Int,
                        id: Long,
                    ) {
                        refreshBiometricStatus()
                    }

                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                }
            refreshBiometricStatus()
            button("Cancel") {
                pendingUnlock = null
                request.wipeKey()
                onUnlockCancelled()
            }
            if (
                !request.originalOnly &&
                    selectedVault in names &&
                    DeviceKeys.enabled(this, selectedVault) &&
                    request.takeAutoBiometric()
            ) {
                val begin = sessionCallback<Unit> { biometricUnlock.performClick() }
                layout.post { begin(Unit) }
            }
        }
    }

    private fun wipeUnlockKeys() {
        pendingUnlock?.wipeKey()
        keyedUnlock?.wipeKey()
        keyedUnlock = null
    }

    internal fun pickFile(maxBytes: Int = 1024 * 1024, done: (ByteArray) -> Unit) {
        require(maxBytes in 1..Vault.transferLimit)
        pickedLimit = maxBytes
        picked = done
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                type = "*/*"
                addCategory(Intent.CATEGORY_OPENABLE)
            },
            1,
        )
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val callback = picked
        val limit = pickedLimit
        if (requestCode == 1) picked = null
        if (requestCode == 1 && resultCode == RESULT_OK && data?.data != null) {
            val uri = requireNotNull(data.data)
            taskDiscarding(
                {
                    contentResolver.openInputStream(uri)?.use { stream ->
                        stream.readBounded(limit)
                    } ?: error("Could not open file")
                },
                onDiscard = { it.fill(0) },
            ) { bytes ->
                guarded { callback?.invoke(bytes) }
            }
        } else if (requestCode == 1) {
            // A cancelled key-file choice returns to the unlock form it came from.
            pendingUnlock?.let(::unlockForm)
        }
    }

    protected fun syncArgs(): Array<Pair<String, Any?>> =
        arrayOf(
            "server" to settings.getString("server", "").orEmpty(),
            "token" to DeviceKeys.token(this),
        )

    /**
     * After an in-app change is saved locally: queues one coalesced background sync instead of
     * making the screen wait for the network, and describes the save. A sync that fails later is
     * reported on this screen while it is open. Run on a task thread.
     */
    protected fun queueSyncAfterChange(): String {
        if (settings.getString("server", "").isNullOrBlank()) return "Saved locally"
        Vault.queueSync { outcome ->
            val error = outcome.exceptionOrNull()
            ui.post {
                if (isFinishing || isDestroyed) return@post
                if (error == null) showCredentialNotice()
                else
                    showFailure(
                        IllegalStateException("Saved locally. Sync pending: ${friendlyError(error)}")
                    )
            }
        }
        return "Saved. Syncing in the background."
    }

    /**
     * Runs a decision the person submitted at most once at a time: [controls] are disabled while
     * it runs and enabled again only if it fails, so a double tap never saves twice. A failure is
     * shown and never retried by itself.
     */
    internal fun <T> submit(
        submission: Submission,
        controls: List<View>,
        action: () -> T,
        onFailed: () -> Unit = {},
        done: (T) -> Unit,
    ) {
        if (!submission.begin()) return
        controls.forEach { it.isEnabled = false }
        task({ runCatching(action) }) { result ->
            result.fold(
                {
                    submission.finished()
                    done(it)
                },
                { error ->
                    submission.failed()
                    controls.forEach { it.isEnabled = true }
                    onFailed()
                    showFailure(error)
                },
            )
        }
    }

    override fun onDestroy() {
        picked = null
        wipeUnlockKeys()
        pendingUnlock = null
        super.onDestroy()
    }

    override fun clearSecrets() {
        wipeUnlockKeys()
        screenRevision++
        replacePageScope()
        pendingUnlock = null
        if (::layout.isInitialized) layout.removeAllViews()
    }
}
