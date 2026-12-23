package dev.nelszack.passwordmanager

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.nio.file.Files
import java.nio.file.LinkOption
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
    fun storageIsBoundOffTheMainThread() {
        // On the main thread, a slow cold-boot library load fails app startup (an ANR).
        assertEquals(false, SyntheticStorage.boundOnMainThread)
    }

    @Test
    fun servicesCallingNativeCodeDuringStartupWaitForTheSyntheticRoot() {
        // The runner refuses to start tests unless every probe finished.
        for (probe in StartupProbes.all) assertTrue("${probe.name} must have finished", probe.finished)
        for (probe in StartupProbes.all) {
            assertTrue("${probe.name} must wait at the closed gate", probe.blockedAtGate)
            assertTrue("${probe.name} must run after the gate opened", probe.finishedAt > StartupProbes.openedAt)
            assertTrue("${probe.name} failed: ${probe.result}", probe.result?.isSuccess == true)
        }
        // The credential probe listed the root it reached: synthetic storage, empty at startup,
        // and nothing from the real vaults.
        val listed = StartupProbes.credentials.result!!.getOrThrow() as org.json.JSONArray
        val names = (0 until listed.length()).map(listed::getString)
        val real = vault.context.filesDir.resolve("vaults").list()?.toSet().orEmpty()
        assertTrue("Startup reached real vaults: $names", names.none { it in real })
        assertEquals(emptyList<String>(), names)
        SyntheticStorage.verify(vault.context)
        // The gate is open now, and the binding bypass is refused.
        assertFalse(NativeGate.closed)
        assertThrows(IllegalStateException::class.java) {
            NativeBridge.bindStorage(vault.context, SyntheticStorage.directory.path, "{\"op\":\"status\"}")
        }
    }

    @Test
    fun appRequestsAfterStartupStayInSyntheticStorage() {
        // The app's own startup native call has run by now.
        vault.drain()
        SyntheticStorage.verify(vault.context)
        val real = vault.context.filesDir.resolve("vaults")
        val before = real.list()?.toSet().orEmpty()
        // App code names the real directory with every request; the bound root must win.
        val created = SyntheticKeys.create("Synthetic-Isolation-Key-6230!")
        val name = created.getString("vault")
        try {
            assertTrue(SyntheticStorage.directory.resolve(name).isFile)
            assertFalse(real.resolve(name).exists())
            assertEquals(before, real.list()?.toSet().orEmpty())
        } finally {
            Vault.request("lock")
            SyntheticStorage.directory.resolve(name).delete()
            SyntheticStorage.directory.resolve("$name.storage").deleteRecursively()
        }
    }

    @Test
    fun cleanupNeverFollowsSymbolicLinksOutOfTheCache() {
        val context = vault.context
        val id = java.util.UUID.randomUUID()
        // A stand-in for the vault directory, outside the cache (and away from files/).
        val standIn =
            context.getDir("isolation-stand-in", android.content.Context.MODE_PRIVATE)
                .resolve("$id")
        val kept = standIn.resolve("0123456789abcdef.enc")
        val rootLink = context.cacheDir.resolve("synthetic-storage-link-$id")
        val stale = context.cacheDir.resolve("synthetic-storage-stale-$id")
        try {
            assertTrue(standIn.mkdirs())
            kept.writeText("stand-in vault")
            android.system.Os.symlink(standIn.path, rootLink.path)
            assertTrue(stale.resolve("nested").mkdirs())
            android.system.Os.symlink(standIn.path, stale.resolve("nested/vaults").path)
            stale.resolve("nested/file.enc").writeText("synthetic")
            // The startup sweep removes both stale entries but only the links, not their target.
            SyntheticStorage.sweep(context)
            assertFalse(Files.exists(rootLink.toPath(), LinkOption.NOFOLLOW_LINKS))
            assertFalse(Files.exists(stale.toPath(), LinkOption.NOFOLLOW_LINKS))
            assertEquals("stand-in vault", kept.readText())
            // The process's own storage survives the sweep.
            assertTrue(SyntheticStorage.directory.isDirectory)
            // Nothing outside the cache may be removed, even when named directly.
            assertThrows(IllegalStateException::class.java) {
                SyntheticStorage.remove(context, standIn)
            }
            assertThrows(IllegalStateException::class.java) {
                SyntheticStorage.remove(context, context.cacheDir)
            }
            assertEquals("stand-in vault", kept.readText())
        } finally {
            Files.deleteIfExists(rootLink.toPath())
            kept.delete()
            standIn.delete()
            standIn.parentFile?.delete()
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
