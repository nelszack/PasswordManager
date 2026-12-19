package dev.nelszack.passwordmanager

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Instrumentation tests never reach the app's real vaults (see [SyntheticStorage]). */
@RunWith(AndroidJUnit4::class)
class StorageIsolationTest {
    companion object {
        @org.junit.ClassRule @JvmField val vault = SyntheticVaultRule("isolation")
    }

    @Test
    fun appRequestsAfterStartupStayInSyntheticStorage() {
        // The app's own startup native call has run by now.
        vault.drain()
        SyntheticStorage.verify(vault.context)
        val real = vault.context.filesDir.resolve("vaults")
        val before = real.list()?.toSet().orEmpty()
        // App code names the real directory with every request; the bound root must win.
        val created = Vault.json("create", "password" to "Synthetic-Isolation-Key-6230!")
        val name = created.getString("vault")
        try {
            assertTrue(SyntheticStorage.directory.resolve(name).isFile)
            assertFalse(real.resolve(name).exists())
            assertEquals(before, real.list()?.toSet().orEmpty())
        } finally {
            Vault.request("lock")
            SyntheticStorage.directory.resolve(name).delete()
        }
    }

    @Test
    fun theGuardRefusesARootWithoutItsProbe() {
        val probe = "isolation-probe-synthetic.enc"
        assertThrows(IllegalStateException::class.java) {
            SyntheticStorage.requireIsolated(listOf("0123456789abcdef.enc"), probe)
        }
        assertThrows(IllegalStateException::class.java) {
            SyntheticStorage.requireIsolated(emptyList(), probe)
        }
        SyntheticStorage.requireIsolated(listOf("0123456789abcdef.enc", probe), probe)
    }
}
