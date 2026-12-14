package dev.nelszack.passwordmanager

/** Cached immutable policy from Rust. No keyword lists are maintained on Android. */
internal object AutofillRules {
    @Volatile private var loginRules: LoginFieldRules? = null

    fun login(): LoginFieldRules =
        loginRules
            ?: Vault.json("autofill_rules").getJSONObject("login").let { json ->
                LoginFieldRules { key ->
                        val values = json.getJSONArray(key)
                        (0 until values.length()).map(values::getString)
                    }
                    .also { loginRules = it }
            }
}

/** The reader accepts the Rust JSON's flat string arrays and is testable without JNI. */
internal class LoginFieldRules(readList: (String) -> List<String>) {
    private val tables =
        listOf(
                "priority", "cardTokens", "cardCodeWords", "cardCodeHints", "otpWords", "otpHints",
                "newPasswordHints", "passwordHints", "searchHints", "usernameHints",
            )
            .associateWith(readList)

    private fun readList(key: String): List<String> = tables.getValue(key)

    fun role(description: String, passwordInput: Boolean = false): String? =
        rule(description, passwordInput)?.takeUnless { it == "card-code" || it == "search" }

    /** The first rule that matches, including the card-code and search exclusions. */
    fun rule(description: String, passwordInput: Boolean = false): String? {
        val lower = description.lowercase()
        val normalized = lower.replace(Regex("[^a-z0-9]"), "")
        val words = lower.split(Regex("[^a-z0-9]+"))
        fun hints(key: String) = readList(key).any(normalized::contains)
        val password = passwordInput || hints("passwordHints")
        for (role in readList("priority")) {
            val matches =
                when (role) {
                    "card-code" ->
                        lower.split(Regex("\\s+")).any { it in readList("cardTokens") } ||
                            words.any { it in readList("cardCodeWords") } || hints("cardCodeHints")
                    "one-time-code" -> words.any { it in readList("otpWords") } || hints("otpHints")
                    "new-password" -> password && hints("newPasswordHints")
                    "current-password" -> password
                    "search" -> hints("searchHints")
                    "username" -> hints("usernameHints")
                    else -> error("Unknown login rule: $role")
                }
            if (matches) return role
        }
        return null
    }
}

/** Password targets stay separate: saved current passwords never overwrite signup fields. */
internal data class LoginPasswordFields<T>(
    val current: T?,
    val new: List<T>,
    val saveValue: String?,
) {
    val saveTarget: T?
        get() = new.firstOrNull() ?: current
}

internal fun <T> loginPasswordFields(
    current: List<Pair<T, String?>>,
    new: List<Pair<T, String?>>,
): LoginPasswordFields<T>? {
    if (current.size > 1 || new.size > 2) return null
    val chosen = if (new.isNotEmpty()) new else current
    val value = chosen.firstOrNull()?.second
    return LoginPasswordFields(
        current.firstOrNull()?.first,
        new.map { it.first },
        value?.takeIf { it.isNotEmpty() && chosen.all { field -> field.second == it } },
    )
}
