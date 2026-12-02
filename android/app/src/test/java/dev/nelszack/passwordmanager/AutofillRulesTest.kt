package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

/**
 * Rust asserts this JSON fixture equals its live tables. Decode its flat ASCII string arrays
 * here, avoiding Android's mocked org.json implementation and any JNI calls in JVM tests.
 */
internal object AutofillRulesFixture {
    val login: LoginFieldRules by lazy {
        val json = checkNotNull(javaClass.getResource("/login_field_rules.json")).readText()
        val arrays = Regex("\"([a-zA-Z]+)\"\\s*:\\s*\\[([^]]*)]")
        val strings = Regex("\"([a-zA-Z0-9-]+)\"")
        val tables = arrays.findAll(json).associate { array ->
            array.groupValues[1] to strings.findAll(array.groupValues[2]).map { it.groupValues[1] }.toList()
        }
        LoginFieldRules(tables::getValue)
    }
}

class AutofillRulesTest {
    @Test
    fun newAndConfirmationFieldsAreSaveTargetsAndNeverCurrentPasswordTargets() {
        val fields = checkNotNull(loginPasswordFields(emptyList(), listOf("new" to "secret", "confirm" to "secret")))
        assertNull(fields.current)
        assertEquals(listOf("new", "confirm"), fields.new)
        assertEquals("new", fields.saveTarget)
        assertEquals("secret", fields.saveValue)
    }

    @Test
    fun changedPasswordIsSavedRatherThanTheOldPassword() {
        val fields = checkNotNull(loginPasswordFields(listOf("old" to "before"), listOf("new" to "after", "confirm" to "after")))
        assertEquals("old", fields.current)
        assertEquals("new", fields.saveTarget)
        assertEquals("after", fields.saveValue)
        val login = checkNotNull(loginPasswordFields(listOf("password" to "saved"), emptyList()))
        assertEquals("password", login.current)
        assertEquals("saved", login.saveValue)
    }

    @Test
    fun conflictingOrIncompleteConfirmationCannotBeSaved() {
        for (confirmation in listOf("different", "", null)) {
            val fields = checkNotNull(loginPasswordFields(emptyList(), listOf("new" to "secret", "confirm" to confirmation)))
            assertNull(fields.saveValue)
        }
        assertNull(loginPasswordFields(listOf(1 to "a", 2 to "b"), emptyList()))
        assertNull(loginPasswordFields(emptyList(), listOf(1 to "a", 2 to "a", 3 to "a")))
        assertNull(checkNotNull(loginPasswordFields<String>(emptyList(), emptyList())).saveTarget)
        assertNull(checkNotNull(loginPasswordFields(listOf("password" to ""), emptyList())).saveValue)
    }
}
