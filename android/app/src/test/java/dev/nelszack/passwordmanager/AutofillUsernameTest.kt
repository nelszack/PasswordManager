package dev.nelszack.passwordmanager

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Username fields with no sign-in wording, found by their place before the password field. */
class AutofillUsernameTest {
    private val rules = AutofillRulesFixture.login
    private val text = InputType.TYPE_CLASS_TEXT
    private val email = text or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
    private val phone = InputType.TYPE_CLASS_PHONE
    private val uri = text or InputType.TYPE_TEXT_VARIATION_URI
    private val number = InputType.TYPE_CLASS_NUMBER

    private fun web(description: String, type: String?, autocomplete: String? = null) =
        Forms.usernameCandidate(
            rules.rule(description),
            web = true,
            htmlType = type,
            inputType = 0,
            tokens = autocomplete?.split(" ").orEmpty(),
        )

    private fun app(description: String, inputType: Int, vararg hints: String) =
        Forms.usernameCandidate(rules.rule(description), false, null, inputType, hints.toList())

    @Test
    fun plainTextEmailAndPhoneInputsWithoutWordingAreCandidates() {
        assertTrue(web("j_id0:j_id12 text", "text"))
        assertTrue(web("uid tel", "tel"))
        assertTrue(web("mail", null)) // HTML's default type is text
        assertTrue(web("ident tel", "tel", "section-login tel"))
        assertTrue(web("member_no text", "text", "off"))
        assertTrue(app("et_member_no", text))
        assertTrue(app("et_mobile", phone, "phone"))
        assertTrue(app("et_mail", email))
    }

    @Test
    fun fieldsWithAnotherPurposeAreNotCandidates() {
        // Already classified, or excluded by wording.
        assertFalse(web("username text", "text"))
        assertFalse(web("q search text", "text"))
        assertFalse(web("otp text", "text"))
        assertFalse(web("cvv text", "text"))
        // Inputs that cannot hold a username.
        assertFalse(web("amount", "number"))
        assertFalse(web("homepage", "url"))
        assertFalse(web("notes", "textarea"))
        assertFalse(app("et_server", uri))
        assertFalse(app("et_amount", number))
        // Autocomplete or autofill hints naming another purpose.
        assertFalse(web("fname text", "text", "given-name"))
        assertFalse(web("ship text", "text", "shipping street-address"))
        assertFalse(app("et_name", text, "personName"))
    }

    private data class F(val name: String, val order: Int)

    private fun choose(hinted: List<F>, unhinted: List<F>, password: F?) =
        Forms.chooseUsername(hinted, unhinted, password, F::order).map(F::name)

    @Test
    fun unhintedFieldBeforeThePasswordBecomesTheUsername() {
        val password = F("password", 5)
        assertEquals(
            listOf("member"),
            choose(emptyList(), listOf(F("promo", 1), F("member", 4), F("footer", 9)), password),
        )
        // Only fields before the password; none without a password to anchor on.
        assertEquals(emptyList<String>(), choose(emptyList(), listOf(F("footer", 9)), password))
        assertEquals(emptyList<String>(), choose(emptyList(), listOf(F("member", 1)), null))
        // A hinted username always wins over an unhinted field.
        assertEquals(listOf("email"), choose(listOf(F("email", 9)), listOf(F("member", 4)), password))
    }

    @Test
    fun severalHintedUsernamesNarrowToTheOneBeforeThePassword() {
        val password = F("password", 5)
        assertEquals(
            listOf("login"),
            choose(listOf(F("signup", 1), F("login", 4), F("newsletter", 9)), emptyList(), password),
        )
        // Nothing before the password, or no password: still ambiguous for the caller.
        assertEquals(
            listOf("a", "b"),
            choose(listOf(F("a", 6), F("b", 7)), emptyList(), password),
        )
        assertEquals(listOf("a", "b"), choose(listOf(F("a", 1), F("b", 2)), emptyList(), null))
    }
}
