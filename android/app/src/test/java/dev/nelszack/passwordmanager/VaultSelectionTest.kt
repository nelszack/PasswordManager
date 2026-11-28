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
}
