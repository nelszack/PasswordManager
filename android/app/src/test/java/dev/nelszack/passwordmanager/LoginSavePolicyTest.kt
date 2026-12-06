package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class LoginSavePolicyTest {
    private val alice = SavedLoginCandidate(1, "Personal", "Alice@example.com", "https://example.com")
    private val bob = SavedLoginCandidate(2, "Work", "bob@example.com", "https://example.com:8443")

    private fun plan(
        username: String,
        candidates: List<SavedLoginCandidate>,
        matches: Set<Long> = emptySet(),
        alreadySaved: SavedLoginCandidate? = null,
        target: SavedLoginCandidate? = candidates.firstOrNull(),
        preferUpdate: Boolean = false,
    ) = LoginSavePolicy.plan(username, alreadySaved, candidates, matches, target, preferUpdate)

    @Test
    fun unchangedLoginSuppressesBothCreationAndUpdateChoices() {
        val saved = plan("alice@example.com", listOf(alice, bob), setOf(1), alreadySaved = alice)
        assertEquals(alice, saved.alreadySaved)
        assertTrue(saved.updatable.isEmpty())
        assertNull(saved.preferred)
        // Rust also matches password-only forms; the review must honor that result.
        assertEquals(bob, plan("", listOf(alice, bob), alreadySaved = bob).alreadySaved)
    }

    @Test
    fun capturedUsernameOffersOnlyTheLoginsRustMatched() {
        // Rust ignores case and surrounding whitespace; the app trusts its matches.
        val spaced = alice.copy(id = 3, username = "  ALICE@example.com ")
        val matched = plan(" alice@EXAMPLE.com ", listOf(alice, bob, spaced), setOf(1, 3))
        assertNull(matched.alreadySaved)
        assertEquals(listOf(alice, spaced), matched.updatable)
        assertNull(matched.preferred)
        assertTrue(plan("unknown", listOf(alice)).updatable.isEmpty())
    }

    @Test
    fun missingUsernameOffersEveryLoginAndPrefersTheTargetOnlyWhenRustDoes() {
        val single = plan(" \t", listOf(alice), preferUpdate = true)
        assertEquals(listOf(alice), single.updatable)
        assertEquals(alice, single.preferred)
        val multiple = plan("", listOf(alice, bob))
        assertEquals(listOf(alice, bob), multiple.updatable)
        assertNull(multiple.preferred)
        // A login listed once per saved origin (hostname-only forms) keeps its other entries.
        val elsewhere = alice.copy(origin = "https://example.com:9443")
        val origins = plan("", listOf(alice, elsewhere), preferUpdate = true)
        assertEquals(alice, origins.preferred)
        assertEquals(listOf(alice, elsewhere), origins.updatable)
        val empty = plan("", emptyList(), target = null, preferUpdate = false)
        assertTrue(empty.updatable.isEmpty())
        assertNull(empty.preferred)
    }

    @Test
    fun updatesKeepTheSavedUsername() {
        assertEquals("Alice@example.com", LoginSavePolicy.updateUsername(alice))
        assertNull(LoginSavePolicy.updateUsername(alice.copy(username = "")))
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
