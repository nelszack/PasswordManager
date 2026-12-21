package dev.nelszack.passwordmanager

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.util.Log
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import org.json.JSONArray

class FillActivity : VaultActivity() {
    override val showsCredentialNotices = false

    // The same Material fields and buttons as the app, in the compact sheet.
    override val materialWidgets = true

    // The sheet itself fills from a session it unlocked; the app's own screens never reuse it.
    override fun acceptsAutofillUnlock() = true

    override fun contentScroller(): android.widget.ScrollView =
        object : android.widget.ScrollView(this) {
            override fun onMeasure(width: Int, height: Int) {
                val cap = (resources.displayMetrics.heightPixels * 0.65).toInt()
                val available =
                    if (
                        android.view.View.MeasureSpec.getMode(height) ==
                            android.view.View.MeasureSpec.UNSPECIFIED
                    )
                        cap
                    else android.view.View.MeasureSpec.getSize(height)
                super.onMeasure(
                    width,
                    android.view.View.MeasureSpec.makeMeasureSpec(
                        minOf(cap, available),
                        android.view.View.MeasureSpec.AT_MOST,
                    ),
                )
            }
        }

    override fun onStart() {
        super.onStart()
        window.setLayout(
            (resources.displayMetrics.widthPixels * 0.94).toInt(),
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
        )
        window.setGravity(android.view.Gravity.BOTTOM or android.view.Gravity.CENTER_HORIZONTAL)
    }

    private fun showSheet() {
        window.decorView.alpha = 1f
        window.attributes = window.attributes.apply { dimAmount = 0.25f }
    }

    override fun showFailure(error: Throwable) {
        if (window.decorView.alpha == 0f && generating) {
            showSheet()
            page("Strong password")
            button("Cancel") { finish() }
        } else if (window.decorView.alpha == 0f) {
            showSheet()
            page("Autofill")
            button("Choose account") {
                intent.removeExtra("selected_id")
                prepareFill()
            }
            button("Cancel") { finish() }
        }
        super.showFailure(error)
    }

    private var completedScope: AutofillScope? = null

    // Generating a password never unlocks or reads the vault, so its sheet leaves the vault
    // as it was, even when generation fails or the sheet is dismissed.
    override fun retainVaultOnStop(): Boolean =
        generating ||
            isFinishing && completedScope?.let(Vault::autofillAllows) == true

    override fun delayLockOnLeave(): Boolean = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        setResult(RESULT_CANCELED)
        val padding = (20 * resources.displayMetrics.density).toInt()
        layout.setPadding(padding, padding / 2, padding, padding / 2)
        if (intent.hasExtra("selected_id")) {
            window.decorView.alpha = 0f
            window.attributes = window.attributes.apply { dimAmount = 0f }
        }
        when (intent.getStringExtra("mode")) {
            "save" -> unlock({ save() }, fresh = true, autoBiometric = true)
            "typed" -> prepareTyped()
            "generate" -> fillGenerated()
            else -> prepareFill()
        }
    }

    /**
     * Fills every new-password field with one password from the saved generator settings, like
     * the extension's in-page generator. It needs no unlock and reads nothing from the vault;
     * Android's save prompt offers to keep the password once the form is submitted.
     */
    private fun fillGenerated() {
        val structure =
            intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
                ?: return finish()
        window.decorView.alpha = 0f
        window.attributes = window.attributes.apply { dimAmount = 0f }
        task({
            val form = Forms.read(this, structure) ?: error("Unsupported login form")
            check(form.newPasswords.isNotEmpty()) { "This form has no new-password field" }
            form to Vault.json("generate").getString("password")
        }) { (form, password) ->
            val dataset =
                Dataset.Builder(Forms.presentation(this, AutofillSuggestions.GENERATED_TITLE))
            form.newPasswords.forEach { dataset.setValue(it, AutofillValue.forText(password)) }
            android.widget.Toast.makeText(
                    applicationContext,
                    AutofillSuggestions.GENERATED_NOTICE,
                    android.widget.Toast.LENGTH_LONG,
                )
                .show()
            setResult(
                RESULT_OK,
                Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build()),
            )
            finish()
        }
    }

    private val generating
        get() = intent.getStringExtra("mode") == "generate"

    /** Cards and identities: the person always chooses the item in this sheet. */
    private fun prepareTyped() {
        val structure =
            intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
                ?: return finish()
        task({
            val form = Forms.readTyped(this, structure) ?: error("Unsupported form")
            val scope =
                AutofillScope(
                    structure.activityComponent.packageName,
                    form.origin,
                    form.hostnameOnly,
                )
            val reuse =
                Vault.autofillAllows(scope) && Vault.json("status").getBoolean("unlocked")
            Triple(form, scope, reuse)
        }) { (form, scope, reuse) ->
            showSheet()
            unlock({ chooseTyped(form, scope) }, fresh = !reuse, autoBiometric = true)
        }
    }

    /**
     * With more than five choices, adds a search box that narrows them as you type. Add each
     * choice's text and view to the returned list; a no-match message is announced.
     */
    private fun searchable(count: Int, hint: String): MutableList<Pair<String, android.view.View>> {
        val choices = mutableListOf<Pair<String, android.view.View>>()
        if (count <= 5) return choices
        val search = edit(hint)
        val none = label("")
        none.accessibilityLiveRegion = android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE
        search.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}

                override fun afterTextChanged(s: android.text.Editable?) {
                    val needle = s?.toString()?.trim().orEmpty()
                    var visible = 0
                    for ((text, view) in choices) {
                        val match = needle.isEmpty() || text.contains(needle, ignoreCase = true)
                        view.visibility = if (match) android.view.View.VISIBLE else android.view.View.GONE
                        if (match) visible++
                    }
                    none.text = if (visible == 0) "Nothing matches “$needle”." else ""
                }
            }
        )
        return choices
    }

    private fun chooseTyped(form: TypedForm, scope: AutofillScope) {
        task({ Vault.request("typed_choices", "kind" to form.kind) as JSONArray }) { choices ->
            page(if (form.card) "Choose a card" else "Choose an identity")
            label(java.net.URI(form.origin).host ?: form.origin)
            if (choices.length() == 0)
                label(
                    if (form.card) "No payment cards are saved in this vault."
                    else "No identities are saved in this vault."
                )
            val shown = searchable(choices.length(), if (form.card) "Search cards" else "Search identities")
            for (i in 0 until choices.length()) {
                val choice = choices.getJSONObject(i)
                val owner = choice.opt("username") as? String ?: ""
                val title = listOf(choice.getString("name"), owner).filter(String::isNotBlank).joinToString(" · ")
                button(title) {
                    fillTyped(form, scope, choice.getLong("id"))
                }
                    .also { shown += title to it }
            }
            if (choices.length() == 0)
                button(if (form.card) "Add a payment card" else "Add an identity") {
                    startActivity(
                        addRequestIntent(this)
                            .putExtra(EXTRA_ADD_ITEM_KIND, if (form.card) "payment-card" else "identity")
                    )
                    finish()
                }
            button("Cancel") { finish() }
        }
    }

    private fun fillTyped(form: TypedForm, scope: AutofillScope, id: Long) {
        task({
            Vault.json(
                "typed_values",
                "id" to id,
                "kind" to form.kind,
                "roles" to JSONArray(form.fields.values.distinct()),
            )
        }) { values ->
            val dataset = Dataset.Builder(Forms.presentation(this, "Password Manager"))
            var filled = 0
            for ((field, role) in form.fields) {
                val value = values.optString(role)
                if (value.isNotEmpty()) {
                    dataset.setValue(field, AutofillValue.forText(value))
                    filled++
                }
            }
            if (filled == 0) label("This item has nothing to fill in these fields.")
            else returnToSite(scope, dataset.build())
        }
    }

    private fun prepareFill() {
        val structure =
            intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
                ?: return finish()
        task({
            val form = Forms.read(this, structure) ?: error("Unsupported login form")
            val scope =
                AutofillScope(
                    structure.activityComponent.packageName,
                    form.origin,
                    form.hostnameOnly,
                )
            val reuse =
                Vault.autofillAllows(scope) && Vault.json("status").getBoolean("unlocked")
            Triple(form, scope, reuse)
        }) { (form, scope, reuse) ->
            Log.d("PMAutofill", "Unlock decision: reuse=$reuse code_only=${form.codeOnly}")
            if (!reuse || !intent.hasExtra("selected_id")) showSheet()
            unlock({ fill(form, scope) }, fresh = !reuse, autoBiometric = true)
        }
    }

    private fun returnToSite(scope: AutofillScope, response: Dataset? = null) {
        // The allow list may have changed while the person unlocked.
        if (response != null && !AppAccess.allows(this, scope.caller)) {
            finish()
            return
        }
        completedScope = scope
        Vault.grantAutofill(shownSession, scope)
        Vault.touch()
        if (response != null)
            setResult(
                RESULT_OK,
                Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response),
            )
        finish()
    }

    private fun fill(form: LoginForm, scope: AutofillScope) {
        task({ AutofillSuggestions.entries(form) }) { entries ->
            val chosen =
                (0 until entries.length())
                    .map { entries.getJSONObject(it) }
                    .firstOrNull {
                        selectedVault == intent.getStringExtra("selected_vault") &&
                            it.getLong("id") == intent.getLongExtra("selected_id", -1) &&
                            AutofillSuggestions.token(form, it) ==
                                intent.getStringExtra("selection_token")
                    }
            if (chosen != null) {
                fillChoice(form, scope, chosen)
                return@task
            }
            showSheet()
            page(if (form.codeOnly) "Choose one-time code" else "Choose account")
            label(java.net.URI(form.origin).host ?: form.origin)
            if (form.hostnameOnly)
                label("Choose the saved address you want to use. Check any custom port.")
            if (entries.length() == 0) {
                label(
                    if (form.codeOnly)
                        "No matching authenticator codes. Add this website address to the login that holds its code."
                    else
                        "No saved login matches this site yet. Add this website or app to a login, then try again."
                )
                if (!form.codeOnly)
                    button("Add a login for this site") {
                        startActivity(
                            addRequestIntent(this).putExtra(EXTRA_ADD_LOGIN_ORIGIN, form.origin)
                        )
                        finish()
                    }
                else
                    button("Open Password Manager") {
                        startActivity(
                            android.content.Intent(this, MainActivity::class.java)
                                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                        finish()
                    }
            }
            val choices = searchable(entries.length(), "Search accounts")
            for (i in 0 until entries.length()) {
                val entry = entries.getJSONObject(i)
                val selectedOrigin = AutofillSuggestions.origin(form, entry)
                val address = if (form.hostnameOnly) "\nSaved address: $selectedOrigin" else ""
                val searchText = entry.getString("name") + " " + entry.optString("username")
                button(
                        (if (form.codeOnly) "Fill one-time code · " else "") +
                            entry.getString("name") +
                            " · " +
                            entry.optString("username") +
                            address
                    ) {
                        fillChoice(form, scope, entry)
                    }
                    .also { choices += searchText to it }
                if (entry.optBoolean("has_totp"))
                    button("Copy one-time code for ${entry.getString("name")} and return") {
                        task({
                            Vault.json(
                                "site_otp",
                                "origin" to selectedOrigin,
                                "id" to entry.getLong("id"),
                            )
                        }) { code ->
                            SecretClipboard.copy(
                                this,
                                code.getString("code"),
                                code.getInt("expires_in"),
                                what = "Code copied",
                            )
                            returnToSite(scope)
                        }
                    }
                        .also { choices += searchText to it }
            }
            button("Cancel") { finish() }
        }
    }

    private fun fillChoice(form: LoginForm, scope: AutofillScope, entry: org.json.JSONObject) {
        val selectedOrigin = AutofillSuggestions.origin(form, entry)
        if (form.codeOnly) {
            task({
                Vault.json("site_otp", "origin" to selectedOrigin, "id" to entry.getLong("id"))
            }) { code ->
                val dataset =
                    Dataset.Builder(Forms.presentation(this, entry.getString("name")))
                        .setValue(
                            requireNotNull(form.otp),
                            AutofillValue.forText(code.getString("code")),
                        )
                        .build()
                returnToSite(scope, dataset)
            }
            return
        }
        task({
            val login = Vault.json("login", "origin" to selectedOrigin, "id" to entry.getLong("id"))
            val code =
                if (form.otp != null && entry.optBoolean("has_totp"))
                    Vault.json("site_otp", "origin" to selectedOrigin, "id" to entry.getLong("id"))
                else null
            Pair(login, code)
        }) { (login, code) ->
            val dataset = Dataset.Builder(Forms.presentation(this, entry.getString("name")))
            form.username?.let {
                dataset.setValue(it, AutofillValue.forText(login.optString("username", "")))
            }
            form.password?.let {
                dataset.setValue(it, AutofillValue.forText(login.getString("password")))
            }
            if (form.otp != null && code != null)
                dataset.setValue(form.otp, AutofillValue.forText(code.getString("code")))
            returnToSite(scope, dataset.build())
        }
    }

    private fun save() {
        val origin = intent.getStringExtra("origin") ?: return finish()
        val username = intent.getStringExtra("username").orEmpty()
        val password = intent.getStringExtra("password") ?: return finish()
        intent.removeExtra("password")
        val hostnameOnly = intent.getBooleanExtra("hostname_only", false)
        LoginSaveReview(this, layout, ::guarded).show(
            origin,
            username,
            password,
            hostnameOnly,
        ) {
            setResult(RESULT_OK)
            finish()
        }
    }
}
