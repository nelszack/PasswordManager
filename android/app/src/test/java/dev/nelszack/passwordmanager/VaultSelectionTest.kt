package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class VaultSelectionTest {
    @Test
    fun selectionCapStillAllowsDeselectAndReplace() {
        val ids = (1L..1000L).toMutableSet()
        assertFalse(toggleVaultSelection(ids, 1001))
        assertEquals(1000, ids.size)
        assertTrue(toggleVaultSelection(ids, 500))
        assertFalse(500L in ids)
        assertTrue(toggleVaultSelection(ids, 1001))
        assertEquals(1000, ids.size)
    }

    @Test
    fun selectionCheckDropsOnlyCheckedIdsThatAreNoLongerActive() {
        val ids = linkedSetOf(1L, 2L, 3L)
        // 2 was trashed since; 4 was tapped while the check ran, so it was never checked.
        ids.add(4)
        dropInactiveSelection(ids, checked = listOf(1, 2, 3), active = listOf(3, 1))
        assertEquals(listOf(1L, 3L, 4L), ids.toList())
        // Deselecting during the check is not undone either.
        val deselected = linkedSetOf(1L)
        dropInactiveSelection(deselected, checked = listOf(1, 2), active = listOf(1, 2))
        assertEquals(listOf(1L), deselected.toList())
    }
}
