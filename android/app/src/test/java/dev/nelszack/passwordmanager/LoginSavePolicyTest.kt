package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class LoginSavePolicyTest {
    private val alice = SavedLoginCandidate(1, "Personal", "Alice@example.com", "https://example.com")
    private val bob = SavedLoginCandidate(2, "Work", "bob@example.com", "https://example.com:8443")

    @Test
    fun unchangedLoginSuppressesBothCreationAndUpdateChoices() {
        val plan = LoginSavePolicy.review("alice@example.com", listOf(alice, bob), listOf(alice))
        assertEquals(alice, plan.alreadySaved)
        assertTrue(plan.updatable.isEmpty())
        assertFalse(plan.preferUpdate)
        // Rust also matches password-only forms; the review must honor that result.
        assertEquals(
            bob,
            LoginSavePolicy.review("", listOf(alice, bob), listOf(bob)).alreadySaved,
        )
    }

    @Test
    fun capturedUsernameOnlyOffersMatchingAccountsIgnoringCaseAndWhitespace() {
        val spaced = alice.copy(id = 3, username = "  ALICE@example.com ")
        val plan = LoginSavePolicy.review(" alice@EXAMPLE.com ", listOf(alice, bob, spaced), emptyList())
        assertNull(plan.alreadySaved)
        assertEquals(listOf(alice, spaced), plan.updatable)
        assertFalse(plan.preferUpdate)
        assertTrue(LoginSavePolicy.review("unknown", listOf(alice), emptyList()).updatable.isEmpty())
    }

    @Test
    fun missingUsernameOffersEveryAccountAndPrefersUpdateOnlyForASingleLogin() {
        val single = LoginSavePolicy.review(" \t", listOf(alice), emptyList())
        assertEquals(listOf(alice), single.updatable)
        assertTrue(single.preferUpdate)
        val multiple = LoginSavePolicy.review("", listOf(alice, bob), emptyList())
        assertEquals(listOf(alice, bob), multiple.updatable)
        assertFalse(multiple.preferUpdate)
        assertFalse(LoginSavePolicy.review("Alice@example.com", listOf(alice), emptyList()).preferUpdate)
        val empty = LoginSavePolicy.review("", emptyList(), emptyList())
        assertTrue(empty.updatable.isEmpty())
        assertFalse(empty.preferUpdate)
    }

    @Test
    fun hostnameOnlyUpdateRequiresTheSelectedSavedAddressIncludingItsPort() {
        LoginSavePolicy.checkUpdateOrigin(bob.origin, "https://example.com:8443")
        LoginSavePolicy.checkUpdateOrigin(null, "https://example.com")
        assertThrows(IllegalStateException::class.java) {
            LoginSavePolicy.checkUpdateOrigin(bob.origin, "https://example.com")
        }
        assertThrows(IllegalStateException::class.java) {
            LoginSavePolicy.checkUpdateOrigin(alice.origin, "https://elsewhere.example")
        }
    }
}
