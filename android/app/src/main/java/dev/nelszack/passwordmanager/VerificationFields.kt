package dev.nelszack.passwordmanager

object VerificationFields {
    fun isCode(hints: String): Boolean = isCode(hints, AutofillRules.login())

    internal fun isCode(hints: String, rules: LoginFieldRules): Boolean =
        rules.role(hints) == "one-time-code"
}
