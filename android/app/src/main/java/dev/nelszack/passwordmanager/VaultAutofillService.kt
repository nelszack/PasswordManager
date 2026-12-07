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
    fun loginRole(hints: String, inputType: Int): LoginRole? =
        loginRole(hints, inputType, AutofillRules.login())

    internal fun loginRole(hints: String, inputType: Int, rules: LoginFieldRules): LoginRole? {
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        val password =
            variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD &&
                    inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER
        return when (rules.role(hints, password)) {
            "username" -> LoginRole.USERNAME
            "current-password" -> LoginRole.PASSWORD
            "new-password" -> LoginRole.NEW_PASSWORD
            "one-time-code" -> LoginRole.CODE
            else -> null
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
        private val typedFields: List<Described>,
        private val addresses: List<String>,
    ) {
        fun login(context: Context): LoginForm? = loginForm(context, packageName, logins, addresses)

        fun typed(context: Context): TypedForm? =
            typedForm(context, packageName, typedFields, addresses)
    }

    /** Null for the app's own windows, which are never autofilled. */
    fun scan(context: Context, structure: AssistStructure): Scan? {
        val packageName = structure.activityComponent.packageName
        if (packageName == context.packageName) return null
        val logins = mutableListOf<LoginField>()
        val typed = mutableListOf<Described>()
        val addresses = mutableListOf<String>()
        fun walk(node: AssistStructure.ViewNode, depth: Int = 0, inheritedOrigin: String? = null) {
            if (depth > 100 || node.visibility != View.VISIBLE) return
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
                val role = loginRole(hints, node.inputType)
                if (role != null && id != null)
                    logins.add(
                        LoginField(
                            id,
                            role == LoginRole.USERNAME,
                            role == LoginRole.CODE,
                            node.autofillValue?.takeIf { it.isText }?.textValue?.toString(),
                            nodeOrigin,
                            role == LoginRole.NEW_PASSWORD,
                        )
                    )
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
        return Scan(packageName, logins, typed, addresses)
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

    /** The app, or the single trusted-browser website, that owns every field. */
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
        if (!CallerIdentity.trustedBrowser(context, packageName)) throw Rejected("untrusted_browser")
        val site = CallerIdentity.browserSite(domains.single(), addresses)
        if (site.hostnameOnly && packageName != "com.android.chrome")
            throw Rejected("missing_full_website_address")
        return site.origin to site.hostnameOnly
    }

    fun read(context: Context, structure: AssistStructure): LoginForm? =
        scan(context, structure)?.login(context)

    private fun loginForm(
        context: Context,
        packageName: String,
        fields: List<LoginField>,
        addresses: List<String>,
    ): LoginForm? {
        val domains = fields.mapNotNull { it.origin }.toSet()
        // Counts and fixed reason codes only: never log a structure, origin,
        // username, password, or field value.
        Log.d(
            "PMAutofill",
            "Parsed fields=${fields.size} web_origins=${domains.size} native_addresses=${addresses.size}",
        )
        var hostnameOnly = false
        val origin =
            if (domains.isEmpty()) CallerIdentity.appOrigin(context, packageName)
            else {
                if (domains.size != 1 || fields.any { it.origin != domains.single() })
                    throw Rejected("ambiguous_website_origin")
                if (!CallerIdentity.trustedBrowser(context, packageName))
                    throw Rejected("untrusted_browser")
                val site = CallerIdentity.browserSite(domains.single(), addresses)
                if (site.hostnameOnly && packageName != "com.android.chrome")
                    throw Rejected("missing_full_website_address")
                hostnameOnly = site.hostnameOnly
                site.origin
            }
        val passwordFields = fields.filter { !it.user && !it.code }.distinctBy { it.id }
        val passwords =
            loginPasswordFields(
                passwordFields.filter { !it.newPassword }.map { it.id to it.value },
                passwordFields.filter { it.newPassword }.map { it.id to it.value },
            ) ?: return null
        val users = fields.filter { it.user }.distinctBy { it.id }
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
