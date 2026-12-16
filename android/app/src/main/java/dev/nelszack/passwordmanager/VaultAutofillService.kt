package dev.nelszack.passwordmanager

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.*
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.util.UUID

data class LoginForm(
    val origin: String,
    val username: AutofillId?,
    val password: AutofillId?,
    val userValue: String?,
    val passwordValue: String?,
    val hostnameOnly: Boolean = false,
    val otp: AutofillId? = null,
    val newPasswords: List<AutofillId> = emptyList(),
) {
    val ids
        get() = listOfNotNull(username, password, otp).toTypedArray()

    val codeOnly
        get() = otp != null && username == null && password == null && newPasswords.isEmpty()

    val savePassword
        get() = newPasswords.firstOrNull() ?: password
}

/** A payment-card or identity form: each field's role, as classified by the vault library. */
data class TypedForm(
    val origin: String,
    val hostnameOnly: Boolean,
    val kind: String,
    val fields: Map<AutofillId, String>,
) {
    val ids
        get() = fields.keys.toTypedArray()

    val card
        get() = kind == "payment-card"
}

/** How a field takes part in signing in. */
enum class LoginRole {
    USERNAME,
    PASSWORD,
    NEW_PASSWORD,
    CODE,
}

object Forms {
    class Rejected(val reason: String) : IllegalStateException(reason)

    private val BROWSER_ADDRESS_BARS = setOf("url_bar", "mozac_browser_toolbar_url_view")

    /**
     * The website origin [node] and its children belong to. Also records the browser's own
     * address bar text in [addresses]: framework webDomain drops the port, and only native
     * browser chrome, never page HTML attributes, can supplement it with a full URL.
     */
    private fun visitOrigin(
        node: AssistStructure.ViewNode,
        packageName: String,
        inheritedOrigin: String?,
        addresses: MutableList<String>,
    ): String? {
        if (
            node.idPackage == packageName &&
                node.idEntry in BROWSER_ADDRESS_BARS &&
                node.htmlInfo == null &&
                !node.isFocused
        ) {
            node.text?.toString()?.takeIf { it.isNotBlank() }?.let(addresses::add)
        }
        return node.webDomain?.let { domain ->
            val scheme = node.webScheme ?: throw Rejected("missing_website_scheme")
            CallerIdentity.websiteOrigin("$scheme://$domain")
        } ?: inheritedOrigin
    }

    /** Platform input types supply masking; keyword matching comes only from Rust. */
    internal fun loginRole(hints: String, inputType: Int, rules: LoginFieldRules): LoginRole? =
        signInRole(rules.rule(hints, passwordInput(inputType)))

    private fun passwordInput(inputType: Int): Boolean {
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
            variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD &&
                inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER
    }

    private fun signInRole(rule: String?): LoginRole? =
        when (rule) {
            "username" -> LoginRole.USERNAME
            "current-password" -> LoginRole.PASSWORD
            "new-password" -> LoginRole.NEW_PASSWORD
            "one-time-code" -> LoginRole.CODE
            else -> null
        }

    /** HTML input types that can hold a username, as in the extension's USERNAME_INPUT_TYPES. */
    private val USERNAME_INPUT_TYPES = setOf("text", "email", "tel")
    /** Autocomplete tokens that neither name nor rule out a username field. */
    private val NEUTRAL_AUTOCOMPLETE = setOf("shipping", "billing", "on", "off", "webauthn")
    /** Autocomplete tokens and native autofill hints that allow a username field. */
    private val USERNAME_TOKENS =
        setOf("username", "email", "tel", "emailaddress", "phone", "phonenumber")
    private val TEXT_VARIATIONS =
        setOf(
            InputType.TYPE_TEXT_VARIATION_NORMAL,
            InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
            InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS,
            InputType.TYPE_TEXT_VARIATION_WEB_EDIT_TEXT,
        )

    /**
     * Whether a field that matched no rule (so no sign-in, search, code or card wording) could
     * still be the username: a text, email or phone input whose autocomplete tokens (or, in an
     * app, autofill hints) do not give it another purpose. Such a field counts only when it
     * precedes the password field (see [chooseUsername]), as the extension's form detection does
     * for sites like `<input name="j_id12"> <input type="password">`.
     */
    internal fun usernameCandidate(
        rule: String?,
        web: Boolean,
        htmlType: String?,
        inputType: Int,
        tokens: List<String>,
    ): Boolean {
        if (rule != null) return false
        val textLike =
            if (web) (htmlType ?: "text").lowercase() in USERNAME_INPUT_TYPES
            else
                when (inputType and InputType.TYPE_MASK_CLASS) {
                    InputType.TYPE_CLASS_PHONE -> true
                    InputType.TYPE_CLASS_TEXT ->
                        inputType and InputType.TYPE_MASK_VARIATION in TEXT_VARIATIONS
                    else -> false
                }
        val purposes =
            tokens
                .map { it.lowercase() }
                .filter { it.isNotEmpty() && !it.startsWith("section-") && it !in NEUTRAL_AUTOCOMPLETE }
        return textLike && (purposes.isEmpty() || purposes.any { it in USERNAME_TOKENS })
    }

    /**
     * The username fields to fill, anchored on the first current-password field as the
     * extension's form detection does: several hinted fields (a login form beside a signup or
     * newsletter form) narrow to the last one before the password, and with none, the last
     * unhinted [usernameCandidate] before the password is the username. More than one result
     * stays ambiguous for the caller to refuse.
     */
    internal fun <T> chooseUsername(
        hinted: List<T>,
        unhinted: List<T>,
        password: T?,
        order: (T) -> Int,
    ): List<T> {
        val anchor = password?.let(order) ?: return hinted
        val before = { fields: List<T> -> fields.lastOrNull { order(it) < anchor } }
        return when {
            hinted.size > 1 -> before(hinted)?.let(::listOf) ?: hinted
            hinted.isEmpty() -> listOfNotNull(before(unhinted))
            else -> hinted
        }
    }

    /** One text field's identity, origin, and the text that describes its role. */
    internal data class Described(
        val id: AutofillId,
        val description: String,
        val origin: String?,
        val focused: Boolean,
    )

    /** One sign-in field found by [scan]. */
    internal data class LoginField(
        val id: AutofillId,
        val user: Boolean,
        val code: Boolean,
        val value: String?,
        val origin: String?,
        val newPassword: Boolean = false,
        /** Position in the structure walk, for [chooseUsername]. */
        val order: Int = 0,
    )

    /**
     * Every candidate field of one fill request, from a single walk of the structure: the login
     * fields for [Scan.login] and the card and identity fields for [Scan.typed]. Each keeps its
     * own field limit and description; values stay within this request.
     */
    class Scan
    internal constructor(
        private val packageName: String,
        private val logins: List<LoginField>,
        private val unhinted: List<LoginField>,
        private val typedFields: List<Described>,
        private val addresses: List<String>,
    ) {
        fun login(context: Context): LoginForm? =
            loginForm(context, packageName, logins, unhinted, addresses)

        fun typed(context: Context): TypedForm? =
            typedForm(context, packageName, typedFields, addresses)
    }

    /**
     * Null for the app's own windows, which are never autofilled. Apps not on the allow list are
     * refused before any field is read, for filling and saving alike.
     */
    fun scan(context: Context, structure: AssistStructure): Scan? {
        val packageName = structure.activityComponent.packageName
        if (packageName == context.packageName) return null
        if (!AppAccess.allows(context, packageName)) throw Rejected("app_not_allowed")
        val logins = mutableListOf<LoginField>()
        val unhinted = mutableListOf<LoginField>()
        val typed = mutableListOf<Described>()
        val addresses = mutableListOf<String>()
        val rules = AutofillRules.login()
        var order = 0
        fun walk(node: AssistStructure.ViewNode, depth: Int = 0, inheritedOrigin: String? = null) {
            if (depth > 100 || node.visibility != View.VISIBLE) return
            order++
            val wantLogin = logins.size <= 1000
            val wantTyped = typed.size <= 200
            if (!wantLogin && !wantTyped) return
            val nodeOrigin = visitOrigin(node, packageName, inheritedOrigin, addresses)
            val html = node.htmlInfo?.attributes?.associate { it.first to it.second }.orEmpty()
            val id = node.autofillId
            if (wantLogin) {
                val hints =
                    listOfNotNull(
                            node.idEntry,
                            node.hint,
                            html["autocomplete"],
                            html["type"],
                            html["name"],
                            html["id"],
                            html["label"],
                            html["placeholder"],
                            html["aria-label"],
                            html["class"],
                            html["role"],
                            html["ua-autofill-hints"],
                            html["computed-autofill-hints"],
                        )
                        .plus(node.autofillHints?.toList().orEmpty())
                        .joinToString(" ")
                        .lowercase()
                val rule = rules.rule(hints, passwordInput(node.inputType))
                val role = signInRole(rule)
                fun field(user: Boolean = role == LoginRole.USERNAME) =
                    LoginField(
                        checkNotNull(id),
                        user,
                        role == LoginRole.CODE,
                        node.autofillValue?.takeIf { it.isText }?.textValue?.toString(),
                        nodeOrigin,
                        role == LoginRole.NEW_PASSWORD,
                        order,
                    )
                if (id != null && role != null) logins.add(field())
                else if (
                    id != null &&
                        unhinted.size <= 200 &&
                        node.isEnabled &&
                        node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                        usernameCandidate(
                            rule,
                            node.htmlInfo != null,
                            html["type"],
                            node.inputType,
                            html["autocomplete"]?.split(Regex("\\s+"))
                                ?: if (node.htmlInfo == null) node.autofillHints?.toList().orEmpty()
                                else emptyList(),
                        )
                )
                    unhinted.add(field(user = true))
            }
            if (wantTyped) {
                val variation = node.inputType and InputType.TYPE_MASK_VARIATION
                val password =
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                if (id != null && !password && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                    val description =
                        listOfNotNull(
                                html["autocomplete"],
                                node.idEntry,
                                node.hint,
                                html["name"],
                                html["id"],
                                html["label"],
                                html["placeholder"],
                            )
                            .plus(node.autofillHints?.toList().orEmpty())
                            .joinToString(" ")
                            .take(4096)
                    if (description.isNotBlank())
                        typed.add(Described(id, description, nodeOrigin, node.isFocused))
                }
            }
            for (i in 0 until node.childCount) walk(node.getChildAt(i), depth + 1, nodeOrigin)
        }
        for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode)
        return Scan(packageName, logins, unhinted, typed, addresses)
    }

    /**
     * Card and identity fields, used when the structure has no login fields. The shared vault
     * library assigns roles so the rules match the browser extension's.
     */
    fun readTyped(context: Context, structure: AssistStructure): TypedForm? =
        scan(context, structure)?.typed(context)

    private fun typedForm(
        context: Context,
        packageName: String,
        fields: List<Described>,
        addresses: List<String>,
    ): TypedForm? {
        if (fields.isEmpty()) return null
        val roles =
            Vault.request(
                "typed_fields",
                "fields" to org.json.JSONArray(fields.map(Described::description)),
            ) as org.json.JSONArray
        data class Classified(val field: Described, val kind: String, val role: String)
        val classified =
            fields.indices.mapNotNull { i ->
                roles.optJSONObject(i)?.let {
                    Classified(fields[i], it.getString("kind"), it.getString("role"))
                }
            }
        if (classified.isEmpty()) return null
        // Fill the kind the person is typing into; otherwise prefer a card.
        val kind =
            classified.firstOrNull { it.field.focused }?.kind
                ?: if (classified.any { it.kind == "payment-card" }) "payment-card" else "identity"
        val chosen = classified.filter { it.kind == kind }
        val (origin, hostnameOnly) =
            siteOrigin(context, packageName, chosen.map { it.field.origin }, addresses)
        Log.d("PMAutofill", "Parsed typed form kind=$kind fields=${chosen.size}")
        return TypedForm(origin, hostnameOnly, kind, chosen.associate { it.field.id to it.role })
    }

    /**
     * The app, or the single HTTPS website, that owns every field. Every caller here is already
     * on the allow list ([scan]). A trusted browser's website is confirmed by its native address
     * bar where possible. Any other allowed app showing web content (such as a sign-in page in a
     * WebView) may fill that website's logins by the person's choice: it can read what is filled,
     * and nothing it draws is trusted as an address, so the site matches by hostname only.
     */
    private fun siteOrigin(
        context: Context,
        packageName: String,
        origins: List<String?>,
        addresses: List<String>,
    ): Pair<String, Boolean> {
        val domains = origins.filterNotNull().toSet()
        if (domains.isEmpty()) return CallerIdentity.appOrigin(context, packageName) to false
        if (domains.size != 1 || origins.any { it != domains.single() })
            throw Rejected("ambiguous_website_origin")
        val browser = CallerIdentity.trustedBrowser(context, packageName)
        val site =
            CallerIdentity.browserSite(domains.single(), if (browser) addresses else emptyList())
        if (browser && site.hostnameOnly && packageName != "com.android.chrome")
            throw Rejected("missing_full_website_address")
        return site.origin to site.hostnameOnly
    }

    fun read(context: Context, structure: AssistStructure): LoginForm? =
        scan(context, structure)?.login(context)

    private fun loginForm(
        context: Context,
        packageName: String,
        hinted: List<LoginField>,
        unhinted: List<LoginField>,
        addresses: List<String>,
    ): LoginForm? {
        val passwordFields = hinted.filter { !it.user && !it.code }.distinctBy { it.id }
        val users =
            chooseUsername(
                hinted.filter { it.user }.distinctBy { it.id },
                unhinted,
                passwordFields.firstOrNull { !it.newPassword },
                LoginField::order,
            )
        val inferred = users.singleOrNull()?.takeIf { it in unhinted }
        val fields = hinted.filter { !it.user } + users
        val domains = fields.mapNotNull { it.origin }.toSet()
        // Counts and fixed reason codes only: never log a structure, origin,
        // username, password, or field value.
        Log.d(
            "PMAutofill",
            "Parsed fields=${fields.size} inferred_username=${inferred != null} " +
                "web_origins=${domains.size} native_addresses=${addresses.size}",
        )
        val (origin, hostnameOnly) =
            siteOrigin(context, packageName, fields.map { it.origin }, addresses)
        val passwords =
            loginPasswordFields(
                passwordFields.filter { !it.newPassword }.map { it.id to it.value },
                passwordFields.filter { it.newPassword }.map { it.id to it.value },
            ) ?: return null
        val codes = fields.filter { it.code }.distinctBy { it.id }
        if (users.size > 1 || codes.size > 1)
            return null // don't combine login/signup/frame partitions
        if (passwords.saveTarget == null && users.isEmpty() && codes.isEmpty()) return null
        return LoginForm(
            origin,
            users.firstOrNull()?.id,
            passwords.current,
            users.firstOrNull()?.value,
            passwords.saveValue,
            hostnameOnly,
            codes.firstOrNull()?.id,
            passwords.new,
        )
    }

    fun presentation(context: Context, title: String) =
        RemoteViews(context.packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, title)
        }

    fun pending(context: Context, mode: String, extras: Intent.() -> Unit = {}): PendingIntent {
        val intent =
            Intent(context, FillActivity::class.java).apply {
                action = UUID.randomUUID().toString()
                putExtra("mode", mode)
                extras()
            }
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )
    }
}

class VaultAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        signal: CancellationSignal,
        callback: FillCallback,
    ) {
        Vault.services.execute {
            if (signal.isCanceled) return@execute
            val response = runCatching {
                val structure =
                    request.fillContexts.lastOrNull()?.structure ?: return@runCatching null
                // One walk of the structure serves both the login and the card/identity form.
                val scan = Forms.scan(this, structure) ?: return@runCatching null
                val form =
                    scan.login(this)
                        ?: return@runCatching scan.typed(this)?.let { typed ->
                            FillResponse.Builder()
                                .addDataset(AutofillSuggestions.typedSuggestion(this, request, typed))
                                .build()
                        }
                val scope =
                    AutofillScope(
                        structure.activityComponent.packageName,
                        form.origin,
                        form.hostnameOnly,
                    )
                val reusable =
                    Vault.autofillAllows(scope) &&
                        Vault.json("status").getBoolean("unlocked")
                val builder = FillResponse.Builder()
                val capacity =
                    if (android.os.Build.VERSION.SDK_INT >= 30)
                        request.inlineSuggestionsRequest?.maxSuggestionCount?.coerceIn(1, 20) ?: 20
                    else 20
                val session = Vault.session
                // Only as many accounts as there are chips; a session change refuses the read.
                val chips =
                    if (reusable && session != null && form.ids.isNotEmpty())
                        runCatching { AutofillSuggestions.chips(form, capacity, session) }.getOrNull()
                    else null
                // A lock/re-unlock or grant revocation during the native read drops all metadata.
                val valid = session != null && session == Vault.session && Vault.autofillAllows(scope)
                val entries = if (valid) chips?.getJSONArray("items") else null
                var suggestions = 0
                if (form.ids.isEmpty()) {
                    // A password-only signup can still request Android's save prompt.
                } else if (entries == null || entries.length() == 0) {
                    builder.addDataset(
                        AutofillSuggestions.suggestion(
                            this,
                            request,
                            form,
                            0,
                            if (reusable) "Choose account"
                            else
                                "Unlock to fill " +
                                    (runCatching { java.net.URI(form.origin).host }
                                            .getOrNull()
                                            ?.removePrefix("www.") ?: "this app"),
                            "Password Manager",
                        )
                    )
                    suggestions = 1
                } else {
                    val more = chips?.getBoolean("has_more") == true
                    val count = if (more) capacity - 1 else entries.length()
                    for (i in 0 until count) {
                        val entry = entries.getJSONObject(i)
                        val origin = AutofillSuggestions.origin(form, entry)
                        val port = java.net.URI(origin).port
                        val name = entry.getString("name")
                        val username = entry.opt("username") as? String ?: ""
                        val subtitle =
                            (if (port > 0 && port != 443) "Port $port · " else "") +
                                (if (form.codeOnly) "One-time code · " else "") +
                                name
                        builder.addDataset(
                            AutofillSuggestions.suggestion(
                                this,
                                request,
                                form,
                                i,
                                username.ifBlank { name },
                                subtitle,
                                entry,
                            )
                        )
                    }
                    if (more)
                        builder.addDataset(
                            AutofillSuggestions.suggestion(
                                this,
                                request,
                                form,
                                count,
                                "More accounts",
                                "Password Manager",
                            )
                        )
                    suggestions = count + (if (more) 1 else 0)
                }
                if (form.newPasswords.isNotEmpty())
                    builder.addDataset(
                        AutofillSuggestions.generatedSuggestion(this, request, form, suggestions)
                    )
                form.savePassword?.let { password ->
                    builder.setSaveInfo(
                        SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(password))
                            .apply {
                                val optional = listOfNotNull(form.username) + form.newPasswords.drop(1)
                                if (optional.isNotEmpty()) setOptionalIds(optional.toTypedArray())
                            }
                            .build()
                    )
                }
                Log.d(
                    "PMAutofill",
                    "Suggestions prepared: unlocked=$reusable code_only=${form.codeOnly}",
                )
                builder.build()
            }
                .onFailure { error ->
                    Log.w(
                        "PMAutofill",
                        "Fill rejected: ${(error as? Forms.Rejected)?.reason ?: error.javaClass.simpleName}",
                    )
                }
                .getOrNull()
            if (!signal.isCanceled) callback.onSuccess(response)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        Vault.services.execute {
            runCatching {
                val structure =
                    request.fillContexts.lastOrNull()?.structure ?: error("Missing login form")
                val form = Forms.read(this, structure) ?: error("Unsupported login form")
                check(!form.passwordValue.isNullOrEmpty()) { "No password to save" }
                val pending =
                    Forms.pending(this, "save") {
                        putExtra("origin", form.origin)
                        putExtra("hostname_only", form.hostnameOnly)
                        putExtra("username", form.userValue.orEmpty())
                        putExtra("password", form.passwordValue)
                    }
                callback.onSuccess(pending.intentSender)
            }
                .onFailure { callback.onFailure("Could not prepare login saving") }
        }
    }
}
