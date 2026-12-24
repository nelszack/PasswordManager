package dev.nelszack.passwordmanager

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import org.json.JSONArray
import org.json.JSONObject

private const val ROW_PAGE_SIZE = 50
/** Preference holding the vault list's [ListSort]. */
private const val LIST_SORT = "list_sort"
/** Set by the autofill sheet: the site to add a login for. */
internal const val EXTRA_ADD_LOGIN_ORIGIN = "dev.nelszack.passwordmanager.ADD_LOGIN_ORIGIN"
/** From an empty card or identity picker: open a new item of that type after unlocking. */
internal const val EXTRA_ADD_ITEM_KIND = "dev.nelszack.passwordmanager.ADD_ITEM_KIND"
/** Required with either add extra; see [AddRequestToken]. */
internal const val EXTRA_ADD_REQUEST_TOKEN = "dev.nelszack.passwordmanager.ADD_REQUEST_TOKEN"

/** Opens the vault app from the autofill sheet, authorized to carry an add request. */
internal fun addRequestIntent(context: Context): Intent =
    Intent(context, MainActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        .putExtra(EXTRA_ADD_REQUEST_TOKEN, AddRequestToken.issue())

/** Matches the vault's per-attachment limit. */

open class MainActivity : ManagementActivity() {
    override fun showItems(message: String) {
        items(message = message)
    }

    override fun showDetail(id: Long) {
        detail(id)
    }

    // Returns to the vault list when unlocked, or the start screen when locked.
    // Only the Lock button locks (see lockNow).
    override fun showHome() {
        navigate("Vault")
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        takeAddRequest(intent)
        if (!openShortcut()) home()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeAddRequest(intent)
        if (openShortcut()) return
        if (pendingAddOrigin != null || pendingAddKind != null || pendingShortcut != null) home()
    }

    /** Launcher shortcut: "search" opens the vault with search focused after unlock. */
    private var pendingShortcut: String? = null

    /** The generator needs no unlock, so its shortcut opens it at once. */
    private fun openShortcut(): Boolean {
        if (pendingShortcut != "generate") return false
        pendingShortcut = null
        generator(back = { showHome() })
        return true
    }

    private var pendingAddKind: String? = null

    /** A site autofill couldn't fill: offer to add a login for it after unlocking. */
    private var pendingAddOrigin: String? = null

    private fun takeAddRequest(intent: Intent?) {
        when (intent?.action) {
            "dev.nelszack.passwordmanager.SHORTCUT_SEARCH" -> pendingShortcut = "search"
            "dev.nelszack.passwordmanager.SHORTCUT_GENERATE" -> pendingShortcut = "generate"
        }
        if (intent == null) return
        val kind = intent.getStringExtra(EXTRA_ADD_ITEM_KIND)
        val origin = intent.getStringExtra(EXTRA_ADD_LOGIN_ORIGIN)
        val token = intent.getStringExtra(EXTRA_ADD_REQUEST_TOKEN)
        intent.removeExtra(EXTRA_ADD_ITEM_KIND)
        intent.removeExtra(EXTRA_ADD_LOGIN_ORIGIN)
        intent.removeExtra(EXTRA_ADD_REQUEST_TOKEN)
        if (kind == null && origin == null) return
        // This activity is exported; only this app's own autofill sheet may ask it to add an item.
        if (!AddRequestToken.consume(token)) return
        if (kind in setOf("payment-card", "identity")) pendingAddKind = kind
        if (origin != null && origin.length <= 2048 && origin.none(Char::isISOControl))
            pendingAddOrigin = origin
    }

    override fun onSessionLocked() {
        home()
    }

    override fun onUnlockCancelled() {
        home()
    }

    // Opening the app goes straight to the fingerprint prompt once; after Lock or Cancel
    // you choose when to unlock.
    private var openedFresh = true

    override fun lockNow() {
        openedFresh = false
        super.lockNow()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) openedFresh = true
    }

    override fun onResume() {
        super.onResume()
        // A session the autofill sheet opened never unlocks the vault-management screen, even
        // after its 5-minute reuse window has passed.
        if (Vault.unlockedFor == UnlockedFor.Autofill) Vault.lock()
        if (layout.childCount == 0 && listScreen?.recycler?.parent == null) home()
        // Returning from Android's autofill settings shows whether it is now on.
        else settingsShown?.let(::settingsHome) ?: reloadOnResume?.invoke()
    }

    private class ListScreen(
        var key: ListKey,
        val recycler: androidx.recyclerview.widget.RecyclerView,
        val model: VaultListModel,
        val loader: ListLoader,
        val restoreChrome: () -> Unit,
        val focusSearch: () -> Unit,
        val refresh: (String) -> Unit,
        val status: (String) -> Unit,
        val dispose: () -> Unit,
    )

    /**
     * What the vault list keeps between visits: its filters, selection and the loaded list. It
     * is replaced as a whole when the vault locks.
     */
    private class ListMemory {
        val filters = ListFilters()
        var screen: ListScreen? = null

        fun dispose() {
            screen?.dispose?.invoke()
            screen = null
        }
    }

    private var list = ListMemory()
    private val filters
        get() = list.filters
    private val listScreen
        get() = list.screen
    /** The search typed but not yet run (scheduled on the page, so a page change cancels it). */
    private var pendingSearch: Runnable? = null

    /** Settings is showing (with its unlock state), so a return from system settings refreshes it. */
    private var settingsShown: Boolean? = null

    override fun onPageChanged(title: String) {
        super.onPageChanged(title)
        // The page's scheduled callbacks (search, code refresh, reveal timers) went with it.
        settingsShown = null
        pendingSearch = null
        listScreen?.loader?.cancel()
    }

    override fun clearSecrets() {
        pendingSearch = null
        list.dispose()
        list = ListMemory()
        super.clearSecrets()
    }

    override fun navigate(tab: String) {
        task({ Vault.json("status").getBoolean("unlocked") }) { unlocked ->
            when (tab) {
                "Vault" -> if (unlocked) items() else home()
                "Tools" -> if (unlocked) tools() else lockedTools()
                else -> settingsHome(unlocked)
            }
        }
    }

    private fun home() {
        page("Password Manager")
        rootNavigation("Vault", false)
        label("YOUR PRIVATE VAULT", 12f)
        label(if (selectedVault.isBlank()) "Bring your vault\nwith you." else "Welcome back.", 32f)
        if (selectedVault.isNotBlank()) {
            val vault = selectedVault
            val name = label(VaultNames.label(this, vault, listOf(vault)), 18f)
            // An unnamed vault is numbered among the others, as in the unlock form.
            if (!VaultNames.named(this, vault))
                task({ (Vault.request("vaults") as JSONArray).strings() }) {
                    name.text = VaultNames.label(this, vault, it)
                }
        }
        label("Your passwords, one-time codes and important details, together on this device.")
        pendingAddOrigin?.let {
            notice("Unlock to add a login for ${Uri.parse(it).host ?: it}.")
        }
        pendingAddKind?.let {
            notice(if (it == "payment-card") "Unlock to add a payment card." else "Unlock to add an identity.")
        }
        if (selectedVault.isNotBlank()) {
            val fingerprint = DeviceKeys.enabled(this, selectedVault)
            notice(
                if (fingerprint) "Fingerprint unlock is set up on this device."
                else "Unlock with your master password or key file."
            )
            primary(if (fingerprint) "Unlock with fingerprint" else "Unlock vault") {
                unlock({ syncAndOpen() }, autoBiometric = true)
            }
            // Opening the app goes straight to the fingerprint prompt.
            if (fingerprint && openedFresh) {
                openedFresh = false
                val start = sessionCallback<Unit> { unlock({ syncAndOpen() }, autoBiometric = true) }
                layout.post { start(Unit) }
            }
        } else primary("Set up your vault") { setupVault() }
        actionRow(
            "Add or restore a vault",
            "Import an existing vault, connect to sync or start fresh",
            "add",
        ) {
            setupVault()
        }
        section("Ready when you need them")
        actionRow(
            "Password generator",
            "Create a strong password without opening your vault",
            "generate",
        ) {
            generator(back = { home() })
        }
        actionRow(
            "Autofill & security",
            "Set up autofill, biometrics and app preferences",
            "settings",
        ) {
            settingsHome(false)
        }
    }

    private fun setupVault() {
        page("Add your vault")
        pageBack = { home() }
        label("Choose how you want to get started.")
        actionRow("Create a new vault", "Start fresh with a master password", "add") { create() }
        actionRow(
            "I already have a vault",
            "Download it from your sync server",
            "sync",
        ) {
            connection()
        }
        section("More options")
        actionRow("Open a vault on this device", "Choose a vault already stored here", "vault") {
            unlock({ syncAndOpen() })
        }
        actionRow("Import a vault file", "Open an existing .enc vault file", "open") {
            pickFile(Vault.transferLimit) { bytes ->
                task({
                    try {
                        Vault.transfer("import_vault", bytes).data as org.json.JSONObject
                    } finally {
                        bytes.fill(0)
                    }
                }) {
                    selectedVault = it.getString("vault")
                    home()
                }
            }
        }
        actionRow("Restore an encrypted backup", "Recover a complete vault from a backup", "restore") {
            restoreBackup()
        }
        actionRow(
            "Import passwords into a new vault",
            "Start from a CSV or JSON file from another password manager",
            "files",
        ) {
            source { uri -> create(importing = uri) }
        }
        actionRow(
            "Use a key file instead of a password",
            "Create or open a vault protected by a key file",
            "key",
        ) {
            createKeyVault()
        }
    }

    private fun lockedTools() {
        page("Tools & recovery")
        rootNavigation("Tools", false)
        notice("Unlock your vault to use search, health checks and recovery tools.")
        primary("Unlock vault") { unlock({ tools() }) }
        actionRow(
            "Password generator",
            "Passwords and passphrases, generated on this device",
            "generate",
        ) {
            generator(back = { lockedTools() })
        }
        actionRow("Add or restore a vault", "Import, download or restore encrypted data", "add") {
            setupVault()
        }
    }

    private fun settingsHome(unlocked: Boolean) {
        page("Settings")
        settingsShown = unlocked
        rootNavigation("Settings", unlocked)
        label("Make the app work the way you do.")
        if (selectedVault.isNotBlank())
            actionRow("Vault name", "Change what this vault is called on this device", "vault") {
                renameVault { settingsHome(unlocked) }
            }
        section("Security")
        actionRow(
            "Biometric unlock",
            if (selectedVault.isNotBlank() && DeviceKeys.enabled(this, selectedVault))
                "Enabled on this device"
            else "Set up fingerprint unlock for your vault",
            "biometric",
        ) {
            unlock({
                rootNavigation("Settings", true)
                biometricSettings()
            })
        }
        actionRow(
            "Mobile settings",
            "Auto-lock, clipboard, history and generation defaults",
            "settings",
        ) {
            preferences { settingsHome(unlocked) }
        }
        section("Autofill")
        // Says whether setup worked, not just where to do it.
        val autofillOn =
            runCatching {
                    getSystemService(android.view.autofill.AutofillManager::class.java)
                        ?.hasEnabledAutofillServices() == true
                }
                .getOrDefault(false)
        actionRow(
            if (autofillOn) "Password autofill: on" else "Turn on password autofill",
            if (autofillOn) "Password Manager is your autofill service. Tap to change it."
            else "Not set up yet. Choose Password Manager as your Android autofill service.",
            "autofill",
        ) {
            startActivity(
                Intent(
                    "android.settings.REQUEST_SET_AUTOFILL_SERVICE",
                    Uri.parse("package:$packageName"),
                )
            )
        }
        val allowedCount = AppAccess.count(this)
        actionRow(
            "Allowed apps",
            when (allowedCount) {
                0 -> "No apps allowed yet. Choose which apps may use autofill and passkeys."
                1 -> "1 app may use autofill and passkeys"
                else -> "$allowedCount apps may use autofill and passkeys"
            },
            "key",
        ) {
            // Changing who may read the vault needs the vault, as biometric setup does.
            unlock({
                rootNavigation("Settings", true)
                allowedApps { navigate("Settings") }
            })
        }
        if (android.os.Build.VERSION.SDK_INT >= 34)
            actionRow(
                "Enable password and passkey provider",
                "Manage your Android credential provider",
            ) {
                startActivity(
                    Intent(
                        "android.settings.CREDENTIAL_PROVIDER",
                        Uri.parse("package:$packageName"),
                    )
                )
            }
        section("Sync & storage")
        actionRow(
            "Cloud sync settings / download vault",
            "Server connection and encrypted cloud vaults",
            "sync",
        ) {
            connection()
        }
        if (unlocked) {
            actionRow("Review sync conflicts", "Compare and resolve changes from other devices") {
                conflicts()
            }
            actionRow("Files & backups", "Encrypted recovery and portable data transfers") {
                files()
            }
        }
        section("Help")
        actionRow("Help & tips", "Autofill, sync, backups, and what to do if you're stuck") {
            help(unlocked)
        }
        label("Password Manager · ${packageManager.getPackageInfo(packageName,0).versionName}", 12f)
    }

    /** Names the selected vault on this device, like the desktop app and `pm vaults --rename`. */
    private fun renameVault(back: () -> Unit) {
        val vault = selectedVault
        task({ (Vault.request("vaults") as JSONArray).strings() }) { vaults ->
            page("Vault name")
            pageBack = back
            label("The name is kept on this device only. The encrypted vault is not changed.")
            val name = edit("Vault name", VaultNames.label(this, vault, vaults))
            primary("Save name") {
                val problem = VaultNames.problem(name.text.toString())
                if (problem != null) {
                    name.error = problem
                    name.requestFocus()
                    return@primary
                }
                VaultNames.save(this, vault, name.text.toString())
                back()
            }
            button("Cancel") { back() }
        }
    }

    private fun help(unlocked: Boolean) {
        page("Help & tips")
        pageBack = { settingsHome(unlocked) }
        for ((title, body) in
            listOf(
                "Copy without opening an item" to
                    "Long-press an item in your vault list to copy its username, password or one-time code.",
                "Change several items at once" to
                    "Choose “Select items” in your vault list and tap the items. Then add a tag, star them from the top bar, or move them to the trash.",
                "Autofill in apps and browsers" to
                    "In Settings, choose “Turn on password autofill” and pick Password Manager (the row then reads “Password autofill: on”). Only apps you allow can use it: open the app's sign-in screen once, then allow it in Settings → Allowed apps. When you sign in, tap the suggestion above the keyboard. If nothing matches, add the website or app to the login.",
                "Switching apps" to
                    "The vault stays unlocked briefly after you leave the app (Mobile settings → Lock after leaving the app), so you can paste a code and come back. Turning off the screen always locks it.",
                "Clipboard" to
                    "Copied passwords and codes are cleared after the time in Mobile settings, and when the vault locks.",
                "Sync with other devices" to
                    "Sync stores only encrypted vaults on your own server. You need its HTTPS address and a device credential from whoever runs it.",
                "Change your password or key file" to
                    "Use Tools → Vault credentials on one device and let the vault sync. A key file is never synced: copy the new one to your other devices yourself, and keep the old one until they have all synced.",
                "Vault files from elsewhere" to
                    "Add or restore a vault (shown while locked) opens an encrypted .enc vault file or a backup, or imports passwords from another password manager into a new vault.",
                "Backups" to
                    "Tools → Files & backups creates an encrypted backup that restores everything. Keep its password safe.",
                "Forgot the master password?" to
                    "There is no reset. A key-file vault opens with its key file, and an encrypted backup opens with its own backup password.",
            )) {
            section(title)
            label(body, 15f)
        }
    }

    private fun biometricSettings() {
        page("Biometric unlock")
        pageBack = { navigate("Settings") }
        val enabled = DeviceKeys.enabled(this, selectedVault)
        notice(if (enabled) "Enabled on this device" else "Not set up for this vault")
        label(
            "Use your fingerprint to unlock this vault. Your original master password or key file remains your recovery method."
        )
        if (enabled)
            button("Disable biometric unlock") {
                confirm("Disable fingerprint unlock for this vault on this device?", "Disable") {
                    DeviceKeys.disable(this, selectedVault)
                    biometricSettings()
                }
            }
        else if (!Vault.primaryUnlock)
            primary("Unlock with password or key file") { unlockOriginal { biometricSettings() } }
        else
            primary("Enable biometric unlock") {
                taskDiscarding(
                    { Vault.keyReply("biometric_material") },
                    { (_, material) -> material.fill(0) },
                ) { (data, material) ->
                    DeviceKeys.enable(this, data.getString("vault"), material) {
                        biometricSettings()
                    }
                }
            }
    }

    private fun syncAndOpen() {
        rootNavigation("Vault", true)
        val syncing = !settings.getString("server", "").isNullOrBlank()
        items(filters.query, if (syncing) "Syncing in the background…" else "", onLoaded = {
            offerRecoveryCleanup()
            val ticket = Ticket(acrossVisits = true)
            val screen = listScreen
            val revision = screen?.model?.revision
            LocalFirstOpen<Any>(
                current = { ticket.deliverable() && listScreen === screen },
                sync = { done -> Vault.queueSync { outcome -> ui.post { done(outcome) } } },
                completed = { outcome ->
                    showCredentialNotice()
                    val result = outcome.getOrNull() as? JSONObject
                    val message =
                        outcome.exceptionOrNull()?.let {
                            "Using the vault on this device; sync will retry. ${friendlyError(it)}"
                        } ?: if (result?.optBoolean("disabled") == true) "" else "Synchronized"
                    // Refresh only a downloaded revision, using the existing selection/cursor
                    // validation. An editor opened during sync retains its original revision.
                    if (result != null && result.optLong("revision", revision ?: 0) != revision)
                        screen?.refresh?.invoke(message)
                    else screen?.status?.invoke(message)
                },
            ).localReady()
        })
    }

    /** Copy actions for a list row, so a value can be copied without opening the item. */
    private fun quickCopy(entry: JSONObject) {
        val id = entry.getLong("id")
        val name = entry.getString("name")
        val username = entry.opt("username") as? String ?: ""
        val profile = MobileItemProfiles.get(entry.getString("kind"))
        val owner = profile?.optString("owner")?.substringBefore(" (")?.ifBlank { null } ?: "Username"
        val secret = profile?.optString("secret")?.substringBefore(" (")?.ifBlank { null } ?: "Password"
        val secretWord = profile?.optString("secret_phrase")?.ifBlank { null } ?: "password"
        val choices = mutableListOf<Pair<String, () -> Unit>>()
        if (username.isNotBlank())
            choices += "Copy ${owner.replaceFirstChar { it.lowercase() }}" to
                { SecretClipboard.copy(this, username, what = "$owner copied") }
        choices +=
            "Copy $secretWord" to
                {
                    task({ Vault.commandJson(VaultCommands.item(id)).optString("password") }) {
                        if (it.isNotEmpty()) SecretClipboard.copy(this, it, what = "$secret copied")
                        else notice("$name has nothing to copy.")
                    }
                }
        if (VaultCommands.authenticatorMode(entry) == "totp" || entry.optBoolean("has_totp"))
            choices +=
                "Copy one-time code" to
                    {
                        task({ Vault.commandJson(VaultCommands.authenticatorCode(id)) }) {
                            SecretClipboard.copy(
                                this,
                                it.getString("code"),
                                it.getInt("expires_in"),
                                what = "Code copied",
                            )
                        }
                    }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(name)
            .setItems(choices.map { it.first }.toTypedArray()) { _, which ->
                guarded { choices[which].second() }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Creates and opens a vault; [importing] is then previewed for import into it. */
    private fun create(importing: Uri? = null) {
        page("Create vault")
        pageBack = { setupVault() }
        if (importing != null)
            label("First create the new vault. You review the import before anything is added to it.")
        val vaultName = edit("Vault name", "Personal vault")
        label("Choose a master password you can remember. Use at least 14 characters, such as several unrelated words.")
        val password = edit("Master password (at least 14 characters)", secret = true)
        val strength = label("", 13f)
        strength.accessibilityLiveRegion = android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE
        val confirmation = edit("Confirm master password", secret = true)
        var suggested = ""
        lateinit var suggestion: android.widget.TextView
        button("Suggest a passphrase") {
            task({ Vault.json("generate", "passphrase" to true, "words" to 6, "separator" to "-") }) {
                val phrase = it.getString("password")
                suggested = phrase
                password.setText(phrase)
                confirmation.setText(phrase)
                // One current suggestion, shown so it can be written down; a new one replaces it.
                suggestion.text = "Your new master password:\n$phrase\nWrite it down before you continue."
                suggestion.visibility = android.view.View.VISIBLE
            }
        }
        suggestion = label("", 16f).apply { visibility = android.view.View.GONE }
        password.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun afterTextChanged(s: android.text.Editable?) {
                    // Editing the password retires the suggestion, so only the value in use shows.
                    if (suggested.isNotEmpty() && !s.contentEquals(suggested)) {
                        suggested = ""
                        suggestion.text = ""
                        suggestion.visibility = android.view.View.GONE
                    }
                }
            }
        )
        var problem: String? = "Enter a master password."
        var check: Runnable? = null
        // Counts edits, so a strength result for an earlier value is dropped without keeping it.
        var edits = 0
        val checkLater = sessionCallback<Int> { edit ->
            if (edit != edits) return@sessionCallback
            keyTask(KeyMaterial.utf8(password.text), {
                Vault.requestWithKey("passcheck", it) as org.json.JSONObject
            }) { result ->
                if (edit != edits) return@keyTask
                problem = result.optString("master_problem").takeIf { it.isNotBlank() && it != "null" }
                strength.text =
                    "Strength: ${result.optString("rating")}" +
                        (problem?.let { " · ${it.replaceFirstChar(Char::uppercase)}" } ?: " · Good to use")
            }
        }
        password.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun afterTextChanged(s: android.text.Editable?) {
                    val length = s?.length ?: 0
                    val edit = ++edits
                    check?.let(pageScope::cancel)
                    problem = if (length < 14) "use at least 14 characters" else problem
                    strength.text = if (length == 0) "" else if (length < 14)
                        "${14 - length} more characters needed" else "Checking strength…"
                    if (length >= 14) {
                        check = Runnable { checkLater(edit) }
                        pageScope.schedule(300, check!!)
                    }
                }
            }
        )
        notice(
            "There is no password reset. If you forget this password, the vault cannot be opened. Write it down somewhere safe, and create an encrypted backup once you add items (Tools → Files & backups)."
        )
        primary("Create vault") {
            VaultNames.problem(vaultName.text.toString())?.let {
                vaultName.error = it
                vaultName.requestFocus()
                return@primary
            }
            if (password.text.length < 14 || problem != null) {
                // Checked before submitting, so nothing typed is lost.
                password.error = (problem ?: "Use at least 14 characters").replaceFirstChar(Char::uppercase)
                password.requestFocus()
                return@primary
            }
            if (!password.text.contentEquals(confirmation.text)) {
                confirmation.error = "The passwords don't match yet."
                confirmation.requestFocus()
                return@primary
            }
            val label = vaultName.text.toString()
            // Creating opens the new vault, replacing any open session. The fields keep the
            // password until it worked, so a failure loses nothing typed.
            keyTask(
                KeyMaterial.utf8(password.text),
                { Vault.requestWithKey("create", it) as org.json.JSONObject },
                changesSession = true,
            ) {
                KeyMaterial.wipe(password.text)
                KeyMaterial.wipe(confirmation.text)
                selectedVault = it.getString("vault")
                VaultNames.save(this, selectedVault, label)
                if (importing != null) {
                    rootNavigation("Vault", true)
                    importItems(importing)
                } else items(message = "Vault “${label.trim()}” is ready. Add your first item below.")
            }
        }
        button("Back") { home() }
    }

    private fun focusPendingSearch(search: android.widget.EditText) {
        if (pendingShortcut != "search") return
        pendingShortcut = null
        search.post {
            if (search.isAttachedToWindow) {
                search.requestFocus()
                getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                    .showSoftInput(search, android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
            }
        }
    }

    /**
     * Shows the vault list. Its JVM signature `items(String, String)` is also the entry point the
     * list instrumentation tests and the debug redesign fixture open the list with.
     */
    private fun items(query: String = filters.query, message: String = "") =
        items(query, message, onLoaded = null)

    /** Like [items]; [onLoaded] runs once the first page is on screen. */
    private fun items(query: String, message: String, onLoaded: (() -> Unit)?) {
        task({ MobileItemProfiles.load() }) { profiles -> items(query, message, profiles, onLoaded) }
    }

    private fun items(query: String, message: String, profiles: Map<String, JSONObject>, onLoaded: (() -> Unit)? = null) {
        var firstPage = onLoaded
        pendingAddKind?.let { kind ->
            pendingAddKind = null
            typedEditor(null, JSONObject().put("kind", kind))
            return
        }
        pendingAddOrigin?.let { origin ->
            pendingAddOrigin = null
            val host = runCatching { Uri.parse(origin).host }.getOrNull()?.removePrefix("www.")
            typedEditor(
                null,
                JSONObject()
                    .put("kind", "login")
                    .put("name", host ?: origin)
                    .put("urls", JSONArray().put(origin)),
            )
            return
        }
        filters.query = query
        filters.sort = ListSort.saved(settings.getString(LIST_SORT, null))
        val cached = listScreen
        if (cached != null && cached.key == filters.key()) {
            page("Your vault")
            rootNavigation("Vault")
            cached.restoreChrome()
            mountVirtual(cached.recycler)
            cached.focusSearch()
            cached.refresh(message)
            firstPage?.invoke()
            return
        }
        cached?.dispose?.invoke()
        list.screen = null
        val model = VaultListModel()
        val pinned = mutableListOf<android.view.View>()
        fun pinListHeader(view: android.view.View) {
            pinned.add(view)
            pinHeader(view)
        }
        page("Your vault")
        rootNavigation("Vault")
        val status =
            label(message, 14f).apply {
                visibility =
                    if (message.isBlank()) android.view.View.GONE else android.view.View.VISIBLE
            }
        val search = edit("Search your vault", filters.query)
        // Search stays pinned at the top while the list scrolls.
        pinListHeader(MobileUi.layoutOf(search) ?: search)
        focusPendingSearch(search)
        search.setSingleLine(true)
        search.imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
        val chipBar =
            android.widget.HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false }
        val chips = android.widget.LinearLayout(this)
        chipBar.addView(chips)
        layout.addView(chipBar, MobileUi.margins(this, 12))
        // Filled with a tag picker once the vault's tags are known.
        val tagFilter =
            android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
            }
        layout.addView(tagFilter)
        val sorting =
            android.widget.Spinner(this).apply {
                contentDescription = "Sort items"
                adapter =
                    android.widget.ArrayAdapter(
                        this@MainActivity,
                        android.R.layout.simple_spinner_dropdown_item,
                        ListSort.entries.map { it.label },
                    )
                minimumHeight = MobileUi.dp(this@MainActivity, 48)
                setSelection(filters.sort.ordinal)
            }
        val options =
            listOf("All" to null) + profiles.keys.map { MobileUi.kindLabel(it) to it }
        val count = MobileUi.text(this, "Loading your items…", 13f, muted = true)
        // One row, and no sorting next to the selection controls, so that small screens keep room
        // for the items. A selection keeps the order chosen before it.
        layout.addView(
            android.widget.LinearLayout(this).apply {
                gravity = android.view.Gravity.CENTER_VERTICAL
                addView(count, android.widget.LinearLayout.LayoutParams(0, -2, 1f))
                if (!filters.selecting)
                    addView(sorting, android.widget.LinearLayout.LayoutParams(-2, -2))
            },
            MobileUi.margins(this, if (filters.selecting) 12 else 0),
        )
        // Selection mode: tap rows to choose them, then tag or trash them together.
        val chosen = MobileUi.text(this, "", 14f, muted = true)
        lateinit var tagChosen: android.widget.Button
        lateinit var trashChosen: android.widget.Button
        lateinit var recoverSelection: (String) -> Unit
        /** Runs a bulk [command], then leaves selection mode with [message]. */
        fun applyBulk(command: JSONObject, message: String) {
            task({
                runCatching {
                    Vault.command(command)
                    afterToolChange()
                }
            }) { result ->
                if (result.isFailure) {
                    recoverSelection(
                        "Review the refreshed selection. ${friendlyError(result.exceptionOrNull())}",
                    )
                    return@task
                }
                filters.endSelection()
                items(message = message)
            }
        }
        fun itemCount(n: Int) = "$n ${if (n == 1) "item" else "items"}"
        /** The app bar's star, for the selected items. */
        fun favoriteAction() =
            barAction(R.drawable.pm_icon_star, "Favorite selected items") {
                val ids = filters.selectedIds.toList()
                val selectionRevision = model.revision
                // The same limits as the pinned actions below the list.
                if (!tagChosen.isEnabled) error("Select up to 1,000 items first.")
                track(
                    com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                        .setTitle("Favorites: ${itemCount(ids.size)}")
                        .setItems(arrayOf("Add to favorites", "Remove from favorites")) { _, which ->
                            val add = which == 0
                            applyBulk(
                                VaultCommands.bulkFavorite(ids, selectionRevision, add),
                                if (add) "Added ${itemCount(ids.size)} to favorites."
                                else "Removed ${itemCount(ids.size)} from favorites.",
                            )
                        }
                        .setNegativeButton("Cancel", null)
                        .show(),
                )
            }
        // Every load, page and refresh goes through it and ends in its finish().
        val loader = ListLoader()
        fun updateChosen() {
            val n = filters.selectedIds.size
            chosen.text = if (n == 0) "Tap items to select them" else "$n selected"
            // A first page also re-checks the selection; act on it once it has landed.
            val ready = n in 1..MAX_BULK_SELECTION && loader.phase != ListLoader.Phase.LoadingFirst
            tagChosen.isEnabled = ready
            trashChosen.isEnabled = ready
            trashChosen.text = if (n == 0) "Move to trash" else "Move $n to trash"
        }
        if (filters.selecting) {
            val bar =
                android.widget.LinearLayout(this).apply {
                    gravity = android.view.Gravity.CENTER_VERTICAL
                }
            bar.addView(chosen, android.widget.LinearLayout.LayoutParams(0, -2, 1f))
            bar.addView(
                MobileUi.textButton(this, "Done") {
                    filters.endSelection()
                    items()
                },
            )
            bar.addView(
                MobileUi.textButton(this, "Refresh") {
                        recoverSelection("Review the refreshed selection before continuing.")
                    }
                    .apply { contentDescription = "Refresh selected items" },
            )
            pinListHeader(bar)
            tagChosen =
                MobileUi.button(this, "Add tag…", false) {
                    val ids = filters.selectedIds.toList()
                    val selectionRevision = model.revision
                    val input =
                        android.widget.EditText(this).apply {
                            hint = "Tag (separate several with commas)"
                        }
                    track(
                        com.google.android.material.dialog
                            .MaterialAlertDialogBuilder(this)
                            .setTitle("Add a tag to ${ids.size} items")
                            .setView(input)
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Add tag") { _, _ ->
                                val tags = VaultCommands.parseTags(input.text.toString())
                                if (tags.isEmpty()) return@setPositiveButton
                                applyBulk(
                                    VaultCommands.bulkTags(ids, selectionRevision, tags),
                                    "Tagged ${itemCount(ids.size)} “${tags.joinToString(", ")}”.",
                                )
                            }
                            .show(),
                    )
                }
            trashChosen =
                MobileUi.button(this, "Move to trash", false, danger = true) {
                    val ids = filters.selectedIds.toList()
                    val selectionRevision = model.revision
                    confirm(
                        "Move ${ids.size} items to encrypted trash? You can restore them from Deleted items.",
                        "Move to trash",
                    ) {
                        applyBulk(
                            VaultCommands.bulkTrash(ids, selectionRevision),
                            "Moved ${itemCount(ids.size)} to the trash. Restore from Deleted items.",
                        )
                    }
                }
            pinActions(tagChosen, trashChosen)
            favoriteAction()
            updateChosen()
        } else {
            pinListHeader(
                MobileUi.textButton(this, "Select items") {
                        filters.selecting = true
                        filters.selectedIds.clear()
                        items()
                    }
                    .apply { contentDescription = "Select several items to tag, favorite or move to trash" },
            )
            floatingAction("Add item") { typedEditor(null) }
        }
        // Filled once the full list loads, when any item has Duo Push enrolled.
        val duoShortcut =
            android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
            }
        layout.addView(duoShortcut)
        val empty =
            android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
            }
        layout.addView(empty)
        val header =
            android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                setPadding(
                    MobileUi.dp(this@MainActivity, 20),
                    MobileUi.dp(this@MainActivity, 12),
                    MobileUi.dp(this@MainActivity, 20),
                    0,
                )
            }
        while (layout.childCount > 0) {
            val child = layout.getChildAt(0)
            layout.removeViewAt(0)
            header.addView(child)
        }
        val recycler =
            androidx.recyclerview.widget.RecyclerView(this).apply {
                layoutManager = androidx.recyclerview.widget.LinearLayoutManager(this@MainActivity)
                itemAnimator = null
                clipToPadding = false
                setPadding(0, 0, 0, MobileUi.dp(this@MainActivity, 96))
                contentDescription = "Vault items"
                importantForAutofill =
                    android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            }
        val rowAdapter =
            VaultRowsAdapter(
                filters.selecting,
                { it in filters.selectedIds },
                { entry ->
                    val id = entry.getLong("id")
                    if (filters.selecting) {
                        if (!toggleVaultSelection(filters.selectedIds, id)) {
                            showFailure(
                                IllegalStateException("Select up to 1,000 items at a time."),
                            )
                        }
                        updateChosen()
                    } else guarded { detail(id) }
                },
                { entry -> guarded { quickCopy(entry) } },
            )
        var requestNext: () -> Unit = {}
        val more = MobileUi.button(this, "Loading items…") { requestNext() }
        val footer = SingleViewAdapter(more, MobileUi.dp(this, 20)).apply { shown = false }
        recycler.adapter =
            androidx.recyclerview.widget.ConcatAdapter(
                androidx.recyclerview.widget.ConcatAdapter.Config.Builder()
                    .setStableIdMode(
                        androidx.recyclerview.widget.ConcatAdapter.Config.StableIdMode
                            .ISOLATED_STABLE_IDS,
                    )
                    .build(),
                SingleViewAdapter(header),
                rowAdapter,
                footer,
            )
        val searchTiming = SearchTiming()
        lateinit var screen: ListScreen
        fun active() = listScreen === screen && recycler.parent != null
        lateinit var load: (Int) -> Unit
        /** Loads one page of the query [token] belongs to. */
        lateinit var fetchPage: (Long, Int, String?, Int) -> Unit
        var cancelRestore: () -> Unit = {}
        fun drawTags(values: JSONArray) {
            val tags = sortedSetOf(String.CASE_INSENSITIVE_ORDER)
            for (i in 0 until values.length()) tags.add(values.getString(i))
            filters.tag?.let(tags::add)
            tagFilter.removeAllViews()
            if (tags.isEmpty()) return
            val choices = listOf("All tags") + tags
            tagFilter.addView(
                android.widget.Spinner(this).apply {
                    contentDescription = "Filter by tag"
                    adapter =
                        android.widget.ArrayAdapter(
                            this@MainActivity,
                            android.R.layout.simple_spinner_dropdown_item,
                            choices,
                        )
                    minimumHeight = MobileUi.dp(this@MainActivity, 48)
                    background = MobileUi.shape(this@MainActivity, outline = true, radius = 12)
                    setSelection(
                        choices
                            .indexOfFirst { it.equals(filters.tag, ignoreCase = true) }
                            .coerceAtLeast(0),
                    )
                    onItemSelectedListener =
                        object : android.widget.AdapterView.OnItemSelectedListener {
                            override fun onItemSelected(
                                parent: android.widget.AdapterView<*>?,
                                view: android.view.View?,
                                position: Int,
                                id: Long,
                            ) {
                                val tag = if (position == 0) null else choices[position]
                                if (
                                    tag == filters.tag ||
                                        tag?.equals(filters.tag, ignoreCase = true) == true
                                )
                                    return
                                filters.tag = tag
                                load(ROW_PAGE_SIZE)
                            }

                            override fun onNothingSelected(
                                parent: android.widget.AdapterView<*>?,
                            ) {}
                        }
                },
                MobileUi.margins(this, 12),
            )
        }
        var shownFacets: JSONObject? = null
        var shownFiltered: Boolean? = null
        fun draw(committed: () -> Unit = {}) {
            val filtered = filters.filtered
            val facetsChanged = model.facets !== shownFacets
            if (facetsChanged) {
                model.facets?.let { facets ->
                    drawTags(facets.getJSONArray("tags"))
                }
                shownFacets = model.facets
            }
            val countText =
                "${model.total} ${if (model.total == 1) "item" else "items"}" +
                    if (filtered) " found" else " in your vault"
            if (count.text.toString() != countText) count.text = countText
            if (facetsChanged || shownFiltered != filtered) {
                shownFiltered = filtered
                duoShortcut.removeAllViews()
                if (!filtered) {
                    val accounts =
                        model.facets?.optJSONArray("duo_accounts")?.objects().orEmpty().map {
                            it.getLong("id") to it.getString("name")
                        }
                    if (accounts.isNotEmpty())
                        duoShortcut.addView(
                            MobileUi.row(
                                this,
                                "Duo Push requests",
                                if (accounts.size == 1)
                                    "Approve or deny a login for ${accounts[0].second}"
                                else "Approve or deny logins for ${accounts.size} accounts",
                                "key",
                            ) {
                                guarded { duoInbox(accounts, back = { items() }) }
                            },
                        )
                }
            }
            empty.removeAllViews()
            if (model.total == 0) {
                empty.addView(
                    MobileUi.text(
                        this,
                        if (filtered) "No matching items" else "Your vault is ready",
                        21f,
                        bold = true,
                    ),
                )
                empty.addView(
                    MobileUi.text(
                        this,
                        if (filtered) "Nothing matches the search and filters you chose."
                        else "Add your first login, note or other important detail.",
                        15f,
                        muted = true,
                    ),
                )
                if (filtered)
                    empty.addView(
                        MobileUi.button(this, "Clear all filters") {
                            filters.clearFilters()
                            items()
                        },
                    )
            }
            rowAdapter.submitList(model.rows, committed)
            val remaining = model.total - model.rows.size
            more.text = "Show ${minOf(ROW_PAGE_SIZE, remaining)} more of $remaining"
            more.isEnabled = !loader.busy
            footer.shown = remaining > 0
        }
        load = { restoreCount ->
            var restoreGoal = restoreCount
            var savedPosition =
                if (restoreCount > ROW_PAGE_SIZE) recycler.layoutManager?.onSaveInstanceState()
                else null
            cancelRestore = {
                savedPosition = null
                restoreGoal = 0
            }
            val changedQuery = screen.key != filters.key()
            if (changedQuery) recycler.scrollToPosition(0)
            val needle = search.text.toString()
            filters.query = needle
            // Commit the key only once the replacement first page lands, so an abandoned or
            // failed load can never leave the previous model and cursor cached under this key.
            val key = filters.key()
            val kind = filters.kind
            val tag = filters.tag
            val favorites = filters.favorites
            val sort = filters.sort
            val first = loader.restart(ListLoader.Phase.LoadingFirst)
            if (filters.selecting) updateChosen()
            fetchPage = fetch@{ token, offset, cursor, targetCount ->
                if (!loader.isCurrent(token) || !active()) {
                    loader.finish(token, ok = true)
                    return@fetch
                }
                more.isEnabled = false
                // A new first page also reports which selected items are still active, from the
                // same snapshot, so the selection always matches the revision bulk actions send.
                val checked =
                    if (filters.selecting && offset == 0 && cursor == null)
                        filters.selectedIds.toList()
                    else null
                task({
                    if (!loader.isCurrent(token)) null
                    else
                        runCatching {
                            val started = android.os.SystemClock.elapsedRealtime()
                            val command =
                                if (cursor != null)
                                    VaultCommands.search(
                                        cursor = cursor,
                                        offset = offset,
                                        limit = ROW_PAGE_SIZE,
                                    )
                                else
                                    VaultCommands.search(
                                        query = needle.ifBlank { null },
                                        kind = kind,
                                        sort = sort.field,
                                        descending = sort.descending,
                                        tags = listOfNotNull(tag),
                                        favorite = if (favorites) true else null,
                                        offset = offset,
                                        limit =
                                            if (offset == 0)
                                                targetCount.coerceIn(ROW_PAGE_SIZE, 1000)
                                            else ROW_PAGE_SIZE,
                                        includeFacets = offset == 0,
                                        cacheResults = offset == 0,
                                    )
                            Vault.commandJson(command, selected = checked) to
                                (android.os.SystemClock.elapsedRealtime() - started)
                        }
                }) { measured ->
                    val error = measured?.exceptionOrNull()
                    // Ended either way; a superseded load changes nothing.
                    if (measured == null || !loader.finish(token, error == null) || !active())
                        return@task
                    if (filters.selecting) updateChosen()
                    if (error != null) {
                        more.isEnabled = true
                        if (
                            cursor != null &&
                                error.message?.contains("List cursor expired; restart the list") ==
                                    true
                        )
                            load(model.rows.size)
                        else {
                            if (offset == 0 && cursor == null) {
                                // The first page failed: say so, and let Show more (or scrolling
                                // to the end) retry this query instead of the replaced one.
                                count.text = "Couldn't load your items"
                                more.text = "Try again"
                                footer.shown = true
                                requestNext = { load(restoreCount) }
                            }
                            throw error
                        }
                        return@task
                    }
                    val (result, elapsed) = measured.getOrThrow()
                    if (offset == 0) searchTiming.completed(elapsed)
                    if (!model.page(result, offset)) {
                        load(model.rows.size)
                        return@task
                    }
                    if (offset == 0) screen.key = key
                    if (checked != null) {
                        val survivors = result.getJSONArray("selected")
                        dropInactiveSelection(
                            filters.selectedIds,
                            checked,
                            (0 until survivors.length()).map(survivors::getLong),
                        )
                        updateChosen()
                    }
                    draw {
                        if (offset == 0) {
                            firstPage?.invoke()
                            firstPage = null
                        }
                        val position = savedPosition
                        if (
                            loader.isCurrent(token) &&
                                position != null &&
                                model.rows.size >= minOf(restoreGoal, model.total)
                        ) {
                            savedPosition = null
                            recycler.layoutManager?.onRestoreInstanceState(position)
                        }
                    }
                    requestNext = {
                        if (model.rows.size < model.total && loader.more(token))
                            fetchPage(token, model.rows.size, model.cursor, 0)
                    }
                    if (model.rows.size < minOf(restoreGoal, model.total)) requestNext()
                }
            }
            fetchPage(first, 0, null, restoreCount)
        }
        recoverSelection = { info ->
            pendingSearch?.let(pageScope::cancel)
            pendingSearch = null
            status.text = info
            status.visibility = android.view.View.VISIBLE
            load(model.rows.size)
        }
        val restoreChrome = {
            pinned.forEach(::pinHeader)
            if (filters.selecting) {
                pinActions(tagChosen, trashChosen)
                favoriteAction()
            } else floatingAction("Add item") { typedEditor(null) }
        }
        screen =
            ListScreen(
                filters.key(),
                recycler,
                model,
                loader,
                restoreChrome,
                { focusPendingSearch(search) },
                { info ->
                    cancelRestore()
                    status.text = info
                    status.visibility =
                        if (info.isBlank()) android.view.View.GONE else android.view.View.VISIBLE
                    val cursor = model.cursor
                    val loadedCount = model.rows.size
                    if (cursor == null) load(model.rows.size)
                    else {
                        val token = loader.restart(ListLoader.Phase.Refreshing)
                        task({
                            if (!loader.isCurrent(token)) null
                            else
                                runCatching {
                                    Vault.command(VaultCommands.refreshList(cursor, loadedCount))
                                        as? JSONObject
                                }
                        }) { outcome ->
                            if (outcome == null || !loader.finish(token, outcome.isSuccess) || !active())
                                return@task
                            // A failed or unusable refresh reloads the list instead.
                            val delta = outcome.getOrNull()
                            if (delta == null || !model.patch(delta)) load(model.rows.size)
                            else {
                                draw()
                                requestNext = {
                                    if (model.rows.size < model.total && loader.more(token))
                                        fetchPage(token, model.rows.size, model.cursor, 0)
                                }
                            }
                        }
                    }
                },
                { info ->
                    status.text = info
                    status.visibility = if (info.isBlank()) android.view.View.GONE else android.view.View.VISIBLE
                },
                {
                    cancelRestore()
                    recycler.adapter = null
                    model.clear()
                    pinned.clear()
                },
            )
        list.screen = screen
        sorting.onItemSelectedListener =
            object : android.widget.AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: android.widget.AdapterView<*>?,
                    view: android.view.View?,
                    position: Int,
                    id: Long,
                ) {
                    val chosen = ListSort.entries[position]
                    // The first call only reports the order already shown.
                    if (chosen == filters.sort) return
                    filters.sort = chosen
                    settings.edit().putString(LIST_SORT, chosen.name).apply()
                    load(ROW_PAGE_SIZE)
                }

                override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
            }
        recycler.addOnScrollListener(
            object : androidx.recyclerview.widget.RecyclerView.OnScrollListener() {
                override fun onScrollStateChanged(
                    view: androidx.recyclerview.widget.RecyclerView,
                    newState: Int,
                ) {
                    if (newState == androidx.recyclerview.widget.RecyclerView.SCROLL_STATE_DRAGGING)
                        cancelRestore()
                }

                override fun onScrolled(
                    view: androidx.recyclerview.widget.RecyclerView,
                    dx: Int,
                    dy: Int,
                ) {
                    if (
                        dy > 0 &&
                            active() &&
                            !loader.busy &&
                            (view.layoutManager as androidx.recyclerview.widget.LinearLayoutManager)
                                .findLastVisibleItemPosition() >= rowAdapter.itemCount - 5
                    )
                        requestNext()
                }
            },
        )
        mountVirtual(recycler)
        fun drawChips() {
            chips.removeAllViews()
            // Favorites is its own toggle; the type chips choose one type.
            chips.addView(
                MobileUi.chip(this, "★ Favorites", filters.favorites) {
                        filters.favorites = !filters.favorites
                        load(ROW_PAGE_SIZE)
                    }
                    .apply {
                        contentDescription = "Favorites only"
                        layoutParams =
                            android.widget.LinearLayout.LayoutParams(-2, -2).apply {
                                marginEnd = MobileUi.dp(this@MainActivity, 8)
                            }
                    },
            )
            for ((title, kind) in options) chips.addView(
                MobileUi.chip(this, title, filters.kind == kind) {
                        filters.kind = kind
                        pendingSearch?.let(pageScope::cancel)
                        pendingSearch = null
                        // Update only the type chips; typing keeps its focus and selection.
                        for (i in 0 until chips.childCount) {
                            val chip = chips.getChildAt(i) as? com.google.android.material.chip.Chip
                            if (chip?.tag != null) chip.isChecked = chip.tag == kind.orEmpty()
                        }
                        load(ROW_PAGE_SIZE)
                    }
                    .apply {
                        tag = kind.orEmpty()
                        layoutParams =
                            android.widget.LinearLayout.LayoutParams(-2, -2).apply {
                                marginEnd = MobileUi.dp(this@MainActivity, 8)
                            }
                    },
            )
        }
        drawChips()
        search.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?,
                    start: Int,
                    count: Int,
                    after: Int,
                ) {}

                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    loader.cancel()
                    filters.query = s?.toString().orEmpty()
                    pendingSearch?.let(pageScope::cancel)
                    val delay =
                        searchTiming.typed(
                            s?.toString().orEmpty(),
                            android.os.SystemClock.elapsedRealtime(),
                        )
                    pendingSearch =
                        Runnable { if (active()) load(ROW_PAGE_SIZE) }
                            .also { pageScope.schedule(delay, it) }
                }

                override fun afterTextChanged(s: android.text.Editable?) {}
            },
        )
        search.setOnEditorActionListener { _, action, _ ->
            if (action == android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH) {
                pendingSearch?.let(pageScope::cancel)
                load(ROW_PAGE_SIZE)
                getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                    .hideSoftInputFromWindow(search.windowToken, 0)
                true
            } else false
        }
        load(ROW_PAGE_SIZE)
    }

    /** Plain-language names for sync conflict fields, matching the desktop app. */
    private fun conflictFieldTitle(field: String) =
        when (field) {
            "password" -> "Password (or the item's main secret)"
            "notes" -> "Notes"
            "metadata" -> "Type, websites and custom fields"
            "history" -> "Password history"
            "authenticator" -> "Authenticator"
            "duo" -> "Duo enrollment"
            "lifecycle" -> "Active or deleted"
            "created" -> "Created"
            "item" -> "Item presence"
            "name" -> "Name"
            "username" -> "Username"
            "url" -> "Website"
            else -> field
        }

    private fun conflicts() {
        task({ Vault.json("cloud_conflicts", *syncArgs()) }) { review ->
            page("Review sync conflicts")
            label(
                "Choose which version to keep for every differing field. Protected values remain hidden. Both original vaults are backed up before applying."
            )
            val choices = mutableListOf<() -> JSONObject>()
            val groups = mutableListOf<Pair<com.google.android.material.button.MaterialButtonToggleGroup, IntArray>>()
            val entries = review.getJSONArray("items")
            if (entries.length() > 0) {
                val all = android.widget.LinearLayout(this).apply { orientation = android.widget.LinearLayout.HORIZONTAL }
                layout.addView(all, MobileUi.margins(this))
                fun chooseAll(side: Int) = groups.forEach { (group, ids) -> group.check(ids[side]) }
                all.addView(
                    MobileUi.textButton(this, "Keep all from this device") { chooseAll(0) },
                    android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
                )
                all.addView(
                    MobileUi.textButton(this, "Keep all from cloud") { chooseAll(1) },
                    android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
                )
            }
            for (i in 0 until entries.length()) {
                val item = entries.getJSONObject(i)
                // The same plain-language names the desktop app uses.
                section(item.optString("local").substringBefore(" · ").ifBlank { "Item ${item.getLong("id")}" })
                label("This device: ${item.optString("local")}\nCloud: ${item.optString("remote")}", 14f)
                val fields = item.getJSONArray("fields")
                if (fields.length() == 0) label("Separate items: both are kept, nothing to choose.")
                for (j in 0 until fields.length()) {
                    val field = fields.getJSONObject(j)
                    val title = conflictFieldTitle(field.getString("field"))
                    label("$title\nThis device: ${field.getString("local")}\nCloud: ${field.getString("remote")}")
                    val group =
                        com.google.android.material.button.MaterialButtonToggleGroup(this).apply {
                            isSingleSelection = true
                            contentDescription = "Version of $title to keep"
                        }
                    val ids =
                        listOf("Keep this device", "Keep cloud")
                            .map { text ->
                                com.google.android.material.button.MaterialButton(
                                        this,
                                        null,
                                        com.google.android.material.R.attr.materialButtonOutlinedStyle,
                                    )
                                    .apply {
                                        id = android.view.View.generateViewId()
                                        this.text = text
                                        group.addView(
                                            this,
                                            android.widget.LinearLayout.LayoutParams(
                                                0,
                                                android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                                                1f,
                                            ),
                                        )
                                    }
                                    .id
                            }
                            .toIntArray()
                    layout.addView(group, MobileUi.margins(this))
                    groups.add(group to ids)
                    choices.add {
                        check(group.checkedButtonId != android.view.View.NO_ID) {
                            "Choose a version for every field ($title)"
                        }
                        JSONObject()
                            .put("id", item.getLong("id"))
                            .put("field", field.getString("field"))
                            .put("side", if (group.checkedButtonId == ids[0]) "local" else "remote")
                    }
                }
            }
            button("Apply choices and sync") {
                val selected = JSONArray().apply { choices.forEach { put(it()) } }
                task({
                    Vault.json(
                        "cloud_resolve",
                        *syncArgs(),
                        "review_token" to review.getString("token"),
                        "choices" to selected,
                    )
                }) { resolved ->
                    // The resolution and recovery copies are saved even if the follow-up sync is
                    // pending.
                    showCredentialNotice()
                    items(message = resolved.getString("message"))
                }
            }
            button("Cancel") { items() }
        }
    }

    /** Lists attachments with save/remove actions and offers to add a file. */
    private fun attachments(entry: JSONObject) {
        val id = entry.getLong("id")
        val attachments = entry.optJSONArray("attachments") ?: JSONArray()
        val passkey = entry.optBoolean("is_passkey")
        if (attachments.length() == 0 && passkey) return
        section("Attachments")
        for (i in 0 until attachments.length()) {
            val attachment = attachments.getJSONObject(i)
            val name = attachment.getString("name")
            actionRow(name, "${MobileUi.byteSize(attachment.getLong("size"))} · Save a copy", "file") {
                destination(name) { uri ->
                    unlock({
                        task({
                            val reply =
                                Vault.transfer("attachment_data", null, "id" to id, "name" to name)
                            try {
                                contentResolver.openOutputStream(uri, "wt")?.use { reply.writeTo(it) }
                                    ?: error("Could not write selected file")
                            } finally {
                                reply.wipe()
                            }
                        }) { detail(id) }
                    })
                }
            }
            button("Remove $name") {
                confirm("Remove the attachment \"$name\"? This cannot be undone.", "Remove") {
                    task({
                        runCatching {
                            Vault.command(
                                VaultCommands.removeAttachment(id, name),
                                entry.getLong("revision"),
                            )
                            afterToolChange()
                        }
                    }) { result ->
                        result.fold({ detail(id) }, { showFailure(it) })
                    }
                }
            }
        }
        if (attachments.length() == 0) label("No attachments", 14f)
        if (!passkey) button("Add attachment") {
            source { uri ->
                unlock({
                    task({
                        runCatching {
                            val name =
                                contentResolver
                                    .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                                    ?.use { if (it.moveToFirst()) it.getString(0) else null }
                                    ?: "attachment"
                            val bytes =
                                contentResolver.openInputStream(uri)?.use {
                                    it.readBounded(Vault.attachmentLimit)
                                } ?: error("Could not open selected file")
                            try {
                                Vault.transfer(
                                        "attachment_add",
                                        bytes,
                                        "id" to id,
                                        "name" to name,
                                        "expected_revision" to entry.getLong("revision"),
                                    )
                                    .wipe()
                            } finally {
                                bytes.fill(0)
                            }
                            afterToolChange()
                        }
                    }) { result ->
                        result.fold({ detail(id) }, { showFailure(it) })
                    }
                })
            }
        }
    }

    private fun detail(id: Long) {
        task({ Vault.commandJson(VaultCommands.item(id)) to MobileItemProfiles.load() }) {
            (entry, profiles) ->
            page("Item details")
            val profile = profiles[entry.getString("kind")]
            // "Identity number (optional)" -> "Identity number"
            fun shortLabel(key: String, fallback: String) =
                profile?.optString(key)?.substringBefore(" (")?.ifBlank { null } ?: fallback
            val ownerLabel = shortLabel("owner", "Username")
            val secretLabel = shortLabel("secret", "Password")
            // "password", "card number", but "API key or token" and "Wi-Fi password".
            val secretWord = shortLabel("secret_phrase", "password")
            pageBack = { items() }
            label(entry.getString("name"), 28f)
            label(MobileUi.kindLabel(entry.getString("kind")).uppercase(), 12f)
            val tags = VaultCommands.tags(entry)
            if (tags.isNotEmpty()) label("Tags: ${tags.joinToString(", ")}", 14f)
            if (!entry.optBoolean("is_passkey")) {
                val starred = entry.optBoolean("favorite")
                barAction(
                    if (starred) R.drawable.pm_icon_star else R.drawable.pm_icon_star_border,
                    if (starred) "Remove from favorites" else "Add to favorites",
                ) {
                    task({
                        runCatching {
                            Vault.command(
                                VaultCommands.setFavorite(id, !starred),
                                entry.getLong("revision"),
                            )
                            afterToolChange()
                        }
                    }) { result ->
                        result.fold({ detail(id) }, { showFailure(it) })
                    }
                }
            }
            val user = entry.opt("username") as? String ?: ""
            if (user.isNotBlank()) {
                section(ownerLabel)
                label(user, 20f)
                button("Copy ${ownerLabel.replaceFirstChar { it.lowercase() }}") {
                    SecretClipboard.copy(this, user, what = "$ownerLabel copied")
                }
            }
            if (entry.optBoolean("has_secret")) {
                section(secretLabel)
                val value = label("••••••••••••", 23f)
                lateinit var reveal: android.widget.Button
                // Like the desktop app, a revealed secret hides itself after 15 seconds.
                val shown =
                    Reveal(pageScope, 15_000) {
                        value.text = "••••••••••••"
                        reveal.text = "Show $secretWord"
                    }
                val actions =
                    pairedActions(
                        "Show $secretWord",
                        "Copy $secretWord",
                        {
                            if (shown.isShown) shown.hide()
                            else
                                task({
                                    Vault.commandJson(VaultCommands.item(id)).getString("password")
                                }) {
                                    value.text = it
                                    reveal.text = "Hide $secretWord"
                                    shown.show()
                                }
                        },
                        {
                            task({
                                Vault.commandJson(VaultCommands.item(id)).getString("password")
                            }) {
                                SecretClipboard.copy(this, it, what = "$secretLabel copied")
                            }
                        },
                    )
                reveal = actions.first
            }
            if (VaultCommands.authenticatorMode(entry) == "totp") {
                section("One-time code")
                val codeView = label("••• •••", 28f)
                val lifetime = label("Loading a fresh code…", 13f)
                codeView.importantForAccessibility =
                    android.view.View.IMPORTANT_FOR_ACCESSIBILITY_YES
                // Time-based codes show at once and refresh by themselves while visible.
                lateinit var showCode: () -> Unit
                var codeTick: Runnable? = null
                showCode = {
                    task({ Vault.commandJson(VaultCommands.authenticatorCode(id)) }) { code ->
                        val expires =
                            android.os.SystemClock.elapsedRealtime() +
                                code.getInt("expires_in") * 1000L
                        codeView.text = code.getString("code").chunked(3).joinToString(" ")
                        codeTick?.let(pageScope::cancel)
                        val tick =
                            sessionCallback<Unit>(acrossVisits = true) {
                                val seconds =
                                    ((expires - android.os.SystemClock.elapsedRealtime() + 999) /
                                            1000)
                                        .coerceAtLeast(0)
                                lifetime.text = "Changes in $seconds seconds"
                                if (seconds == 0L) showCode()
                                else codeTick?.let { pageScope.schedule(1000, it) }
                            }
                        codeTick = Runnable { tick(Unit) }
                        codeTick?.run()
                    }
                }
                showCode()
                button("Copy one-time code") {
                    task({ Vault.commandJson(VaultCommands.authenticatorCode(id)) }) {
                        SecretClipboard.copy(
                            this,
                            it.getString("code"),
                            it.getInt("expires_in"),
                            what = "Code copied",
                        )
                    }
                }
            }
            if (entry.optBoolean("has_duo")) {
                section("Duo Push")
                primary("Check Duo Push requests") {
                    duoInbox(listOf(id to entry.getString("name")), back = { detail(id) })
                }
            }
            val urls = entry.optJSONArray("urls") ?: JSONArray()
            if (urls.length() > 0) {
                section("Websites & apps")
                for (i in 0 until urls.length()) {
                    val url = urls.getString(i)
                    val uri = runCatching { Uri.parse(url) }.getOrNull()
                    // Web addresses open in the browser; app identifiers stay as text.
                    if (uri?.scheme == "https" || uri?.scheme == "http") {
                        actionRow(uri.host ?: url, "Open in browser · $url", "open") {
                            runCatching { startActivity(Intent(Intent.ACTION_VIEW, uri)) }
                                .onFailure { notice("No app can open this address.") }
                        }
                    } else label(url)
                }
            }
            attachments(entry)
            val fields = entry.optJSONArray("fields") ?: JSONArray()
            if (fields.length() > 0) section("Custom fields")
            for (i in 0 until fields.length()) {
                val field = fields.getJSONObject(i)
                val name = field.getString("name")
                val hidden = field.optBoolean("secret")
                label(name, 13f)
                val value = label(if (hidden) "••••••••" else field.optString("value"), 18f)
                if (hidden) {
                    lateinit var reveal: android.widget.Button
                    // Revealed values hide again after 15 seconds, like the password.
                    val shown =
                        Reveal(pageScope, 15_000) {
                            value.text = "••••••••"
                            reveal.text = "Show $name"
                        }
                    val actions =
                        pairedActions(
                            "Show $name",
                            "Copy $name",
                            {
                                if (shown.isShown) shown.hide()
                                else {
                                    value.text = field.optString("value")
                                    reveal.text = "Hide $name"
                                    shown.show()
                                }
                            },
                            { SecretClipboard.copy(this, field.optString("value")) },
                        )
                    reveal = actions.first
                } else button("Copy $name") { SecretClipboard.copy(this, field.optString("value")) }
            }
            val notes = entry.opt("notes") as? String ?: ""
            if (notes.isNotBlank()) {
                section("Notes")
                val value = label("Notes hidden")
                lateinit var toggleNotes: android.widget.Button
                // Notes are longer, so they stay shown for a minute.
                val shown =
                    Reveal(pageScope, 60_000) {
                        value.text = "Notes hidden"
                        toggleNotes.text = "Show notes"
                    }
                toggleNotes = pairedActions(
                    "Show notes",
                    "Copy notes",
                    {
                        if (shown.isShown) shown.hide()
                        else {
                            value.text = notes
                            toggleNotes.text = "Hide notes"
                            shown.show()
                        }
                    },
                    { SecretClipboard.copy(this, notes) },
                ).first
            }
            section("Manage item")
            if (!entry.optBoolean("is_passkey")) primary("Edit item") { typedEditor(entry) }
            actionRow("Password history", "View and restore previous passwords") { history(id) }
            actionRow("Authenticator & Duo", "Manage codes, enrollment and push requests") {
                authenticator(id)
            }
            MobileUi.button(this, "Move to trash", danger = true) {
                    guarded {
                        confirm(
                            "Move this item to encrypted trash? You can restore it from Deleted items.",
                            "Move to trash",
                        ) {
                            task({
                                Vault.command(VaultCommands.delete(id))
                                afterToolChange()
                            }) {
                                items(message = it)
                            }
                        }
                    }
                }
                .also(layout::addView)
        }
    }

    private fun connection() {
        page("Encrypted cloud sync")
        pageBack = { navigate("Settings") }
        label("Connect to your sync server to keep encrypted vaults available across devices.")
        label(
            "You need the server's HTTPS address and a device credential. Whoever runs your sync server creates one credential per device (see “Cloud sync” in the user guide). The server only ever stores encrypted vaults.",
            13f,
        )
        val server = edit("HTTPS server URL", settings.getString("server", "").orEmpty())
        val token = edit("Device credential (leave blank to keep the saved one)", secret = true)
        label(
            "The credential field clears when you connect. If the connection fails, paste the credential again to retry. A blank field keeps a previously saved credential."
        )
        if (DeviceKeys.tokenMigrationPending(this))
            notice(
                "The saved credential is not yet protected by your screen lock. The app retries with each sync; saving the connection again also moves it."
            )
        primary("Save connection") {
            val endpoint = server.text.toString().trim()
            val supplied = token.text.toString().trim()
            token.text.clear()
            check(Uri.parse(endpoint).scheme == "https") { "An HTTPS endpoint is required" }
            task({
                val credential = supplied.ifEmpty { DeviceKeys.token(this) }
                try {
                    Vault.request("cloud_list", "server" to endpoint, "token" to credential)
                } catch (error: Exception) {
                    throw IllegalStateException(
                        "${error.message}\n\nConnection was not saved. Paste the device credential again to retry, or leave it blank to use a previously saved credential.",
                        error,
                    )
                }
                DeviceKeys.saveToken(this, credential)
                settings.edit().putString("server", endpoint).commit()
            }) {
                connection()
            }
        }
        button("List cloud vaults") {
            task({ Vault.request("cloud_list", *syncArgs()) as JSONArray }) { vaults ->
                if (vaults.length() == 0) notice("No vaults on this server yet. Turn on sync for a vault on another device first.")
                for (i in 0 until vaults.length()) {
                    val vault = vaults.getJSONObject(i)
                    val id = vault.getString("id")
                    // Names stay on each device, so the server only knows a short ID and size.
                    val title = "Cloud vault ${id.take(8)}"
                    fun download(copy: Boolean) =
                        task({
                            Vault.json("cloud_download", *syncArgs(), "id" to id, "copy" to copy)
                        }) {
                            selectedVault = it.getString("vault")
                            home()
                        }
                    actionRow(title, "${MobileUi.byteSize(vault.optLong("size"))} · Tap to download", "sync") {
                        download(false)
                    }
                    layout.addView(
                        MobileUi.textButton(this, "Download a comparison copy instead") { download(true) }
                            .apply { contentDescription = "Download a comparison copy of $title" },
                        MobileUi.margins(this),
                    )
                }
            }
        }
        label(
            "Conflicts preserve both encrypted copies. Unlock the vault and use Review sync conflicts to reconcile changes."
        )
        button("Back") { navigate("Settings") }
    }
}
