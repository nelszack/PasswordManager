package dev.nelszack.passwordmanager

import dev.nelszack.passwordmanager.AppAccessEntry.Status
import org.junit.Assert.*
import org.junit.Test

class AppAccessTest {
    private val signer = "AA:BB"
    private val other = "CC:DD"

    @Test
    fun newAppsAreRecordedButNotAllowed() {
        val visited = AppAccessEntry.visit(null, "com.example", signer, "Example", 10)
        assertEquals(Status.NOT_ALLOWED, visited.status)
        assertFalse(visited.allowed)
        assertEquals(signer, visited.signer)
    }

    @Test
    fun approvalHoldsOnlyForTheSameSigner() {
        val allowed = AppAccessEntry("com.example", Status.ALLOWED, signer, 10, "Example")
        assertTrue(AppAccessEntry.visit(allowed, "com.example", signer, "Example", 20).allowed)
        val resigned = AppAccessEntry.visit(allowed, "com.example", other, "Example", 20)
        assertEquals(Status.RESIGNED, resigned.status)
        assertEquals(other, resigned.signer)
        // Approving again binds to the new signer; going back to the old one needs approval too.
        val again = resigned.copy(status = Status.ALLOWED)
        assertEquals(
            Status.RESIGNED,
            AppAccessEntry.visit(again, "com.example", signer, "Example", 30).status,
        )
        val refused = AppAccessEntry("com.example", Status.NOT_ALLOWED, signer, 10, "Example")
        assertEquals(
            Status.NOT_ALLOWED,
            AppAccessEntry.visit(refused, "com.example", other, "Example", 20).status,
        )
    }

    @Test
    fun rotatedKeysKeepTheApproval() {
        val allowed = AppAccessEntry("com.example", Status.ALLOWED, signer, 10, "Example")
        val rotated = AppAccessEntry.visit(allowed, "com.example", other, "Example", 20, rotated = true)
        assertEquals(Status.ALLOWED, rotated.status)
        assertEquals(other, rotated.signer)
    }

    @Test
    fun entriesRoundTripAndRejectDamagedValues() {
        val entry = AppAccessEntry("com.example", Status.RESIGNED, signer, 42, "Odd | label")
        assertEquals(entry, AppAccessEntry.decode("com.example", entry.encode()))
        for (damaged in listOf(null, "", "x|AA|1|L", "a||1|L", "a|AA|soon|L", "a|AA|1"))
            assertNull(damaged, AppAccessEntry.decode("com.example", damaged))
    }

    @Test
    fun labelsAreOneBoundedLine() {
        assertEquals("Bank", AppAccessEntry.cleanLabel(" Ba\nnk ", "com.bank"))
        assertEquals("com.bank", AppAccessEntry.cleanLabel("  ", "com.bank"))
        assertEquals("com.bank", AppAccessEntry.cleanLabel(null, "com.bank"))
        assertEquals(100, AppAccessEntry.cleanLabel("x".repeat(500), "com.bank").length)
    }

    @Test
    fun savesOnlyChangesAndOccasionalLastSeenUpdates() {
        val entry = AppAccessEntry("com.example", Status.ALLOWED, signer, 0, "Example")
        assertTrue(AppAccessEntry.worthSaving(null, entry, 100))
        assertFalse(AppAccessEntry.worthSaving(entry, entry.copy(lastSeen = 50), 100))
        assertTrue(AppAccessEntry.worthSaving(entry, entry.copy(lastSeen = 100), 100))
        assertTrue(AppAccessEntry.worthSaving(entry, entry.copy(lastSeen = 1, label = "New"), 100))
        assertTrue(
            AppAccessEntry.worthSaving(entry, entry.copy(lastSeen = 1, status = Status.RESIGNED), 100)
        )
    }

    @Test
    fun overflowDropsTheOldestRefusedAppsAndNeverAllowedOnes() {
        val entries =
            listOf(
                AppAccessEntry("old.allowed", Status.ALLOWED, signer, 1, "A"),
                AppAccessEntry("old.refused", Status.NOT_ALLOWED, signer, 2, "B"),
                AppAccessEntry("new.refused", Status.NOT_ALLOWED, signer, 3, "C"),
                AppAccessEntry("resigned", Status.RESIGNED, signer, 4, "D"),
            )
        assertEquals(emptyList<String>(), AppAccessEntry.overflow(entries, 4, "none"))
        assertEquals(
            listOf("old.refused", "new.refused"),
            AppAccessEntry.overflow(entries, 2, "none"),
        )
        assertEquals(
            listOf("old.refused", "new.refused", "resigned"),
            AppAccessEntry.overflow(entries, 0, "none"),
        )
        // The app asking now is never dropped, so a full list of allowed apps still records it.
        assertEquals(
            listOf("new.refused", "resigned"),
            AppAccessEntry.overflow(entries, 2, "old.refused"),
        )
        val full = (1..3).map { AppAccessEntry("allowed.$it", Status.ALLOWED, signer, 1, "A") }
        val asking = AppAccessEntry("new.app", Status.NOT_ALLOWED, signer, 9, "N")
        assertEquals(emptyList<String>(), AppAccessEntry.overflow(full + asking, 3, "new.app"))
    }
}
