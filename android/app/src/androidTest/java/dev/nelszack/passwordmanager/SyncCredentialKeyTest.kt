package dev.nelszack.passwordmanager

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyStore
import javax.crypto.KeyGenerator
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The sync credential's Keystore keys against the screen lock. Uses the app's real device-key
 * storage and sets a test PIN, so it runs on an emulator without a screen lock only.
 */
@RunWith(AndroidJUnit4::class)
class SyncCredentialKeyTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val prefs = context.getSharedPreferences("device-keys-v2", Context.MODE_PRIVATE)
    /** A PIN this test set on the emulator, and so must clear again. */
    private var pin: String? = null

    private fun shell(command: String) =
        instrumentation.uiAutomation.executeShellCommand(command).use {
            ParcelFileDescriptor.AutoCloseInputStream(it).readBytes().decodeToString()
        }

    private fun setPin() {
        shell("locksettings set-pin $PIN")
        pin = PIN
        assertTrue("The emulator must accept a test PIN", keyguard.isDeviceSecure)
        assertFalse(keyguard.isDeviceLocked)
    }

    private fun clearPin() {
        shell("locksettings clear --old $PIN")
        pin = null
        assertFalse(keyguard.isDeviceSecure)
    }

    private fun aliases(): List<String> {
        store.load(null)
        return store.aliases().toList().filter { it in ALIASES }
    }

    private fun damage(alias: String) {
        val (iv, data) = prefs.getString(alias, null)!!.split('.')
        val bytes = DeviceKeys.decode(data).also { it[0] = (it[0].toInt() xor 1).toByte() }
        check(prefs.edit().putString(alias, iv + "." + DeviceKeys.encode(bytes)).commit())
    }

    private fun assertDamaged() {
        val error = failure()
        assertEquals(DeviceKeys.DAMAGED, error.message)
        assertTrue("${error.cause}", error.cause is javax.crypto.AEADBadTagException)
    }

    private fun clean() {
        prefs.edit().clear().commit()
        store.load(null)
        for (alias in ALIASES + "pm.sync-token") if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    private fun failure(): Throwable =
        runCatching { DeviceKeys.token(context) }.exceptionOrNull()
            ?: throw AssertionError("Reading the credential must fail")

    /** Replaces [alias]'s key with one this app made but that cannot decrypt. */
    private fun replaceWithEncryptOnlyKey(alias: String) {
        store.deleteEntry(alias)
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }

    @Before
    fun noScreenLock() {
        // Every test starts from no lock, so none skips the paths that set or remove one.
        assertFalse("Run on an emulator without a screen lock", keyguard.isDeviceSecure)
        clean()
    }

    @After
    fun restore() {
        DeviceKeys.beforeMigration = null
        pin?.let { runCatching { clearPin() } }
        clean()
    }

    @Test
    fun legacyKeysAreRetired() {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(
                        "pm.sync-token",
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
        val legacyPrefs = java.io.File(context.dataDir, "shared_prefs/device-keys.xml")
        check(
            context
                .getSharedPreferences("device-keys", Context.MODE_PRIVATE)
                .edit()
                .putString("sync-token", "legacy.data")
                .commit()
        )
        assertTrue(store.containsAlias("pm.sync-token") && legacyPrefs.exists())
        DeviceKeys.retireLegacy(context)
        store.load(null)
        assertFalse(store.containsAlias("pm.sync-token"))
        assertFalse(legacyPrefs.exists())
    }

    @Test
    fun withoutALockTheOpenKeyIsUsedAndALaterLockMovesItToTheStrictKey() {
        DeviceKeys.saveToken(context, "credential-a")
        assertEquals(listOf(OPEN), aliases())
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))

        setPin()
        assertTrue(DeviceKeys.tokenMigrationPending(context))
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))
        assertEquals(listOf(STRICT), aliases())
        assertEquals("credential-a", DeviceKeys.token(context))
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
        assertEquals(listOf(STRICT), aliases())
    }

    @Test
    fun aMigrationNeverOverwritesACredentialSavedMeanwhile() {
        DeviceKeys.saveToken(context, "credential-a")
        setPin()
        var saver: Thread? = null
        DeviceKeys.beforeMigration = {
            DeviceKeys.beforeMigration = null
            // Settings save a new credential while sync is about to move the old one. Unserialised,
            // the save finishes here and the migration then writes the old credential back.
            saver = Thread { DeviceKeys.saveToken(context, "credential-b") }.apply { start() }
            saver!!.join(1500)
        }
        assertEquals("credential-a", DeviceKeys.token(context))
        saver!!.join(10_000)
        assertFalse(saver!!.isAlive)
        assertEquals("credential-b", DeviceKeys.token(context))
        assertEquals(listOf(STRICT), aliases())
    }

    @Test
    fun aFailedMigrationKeepsTheCredentialWorkingAndIsRetriedOnTheNextRead() {
        DeviceKeys.saveToken(context, "credential-a")
        setPin()
        DeviceKeys.beforeMigration = { throw java.security.ProviderException("injected failure") }
        assertEquals("credential-a", DeviceKeys.token(context))
        assertTrue(DeviceKeys.tokenMigrationPending(context))
        assertEquals(listOf(OPEN), aliases())
        assertEquals("credential-a", DeviceKeys.token(context))
        assertTrue(DeviceKeys.tokenMigrationPending(context))

        DeviceKeys.beforeMigration = null
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))
        assertEquals(listOf(STRICT), aliases())
    }

    /**
     * What removing the lock really does here. Before Android 15 Keystore deletes keys that need
     * an unlocked device; Android 15 keeps them, and they stay usable. Forced variants of both
     * outcomes follow, so neither depends on this emulator's version.
     */
    @Test
    fun removingTheScreenLockBehavesAsDocumentedForThisAndroidVersion() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        assertEquals(listOf(STRICT), aliases())
        clearPin()
        if (Build.VERSION.SDK_INT >= 35) {
            assertEquals("credential-a", DeviceKeys.token(context))
        } else {
            assertFalse(STRICT in aliases())
            assertEquals(DeviceKeys.LOCK_REMOVED, failure().message)
        }
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
        assertEquals(listOf(OPEN), aliases())
    }

    @Test
    fun aKeyDeletedWithTheScreenLockAsksToSaveAgain() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        store.deleteEntry(STRICT)
        assertEquals(DeviceKeys.KEY_LOST, failure().message)
        clearPin()
        assertEquals(DeviceKeys.LOCK_REMOVED, failure().message)
    }

    @Test
    fun aKeyKeptButRefusingToDecryptAfterTheLockIsRemovedAsksToSaveAgain() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        replaceWithEncryptOnlyKey(STRICT)
        val locked = failure()
        assertEquals(DeviceKeys.KEY_LOST, locked.message)
        assertTrue("${locked.cause}", locked.cause is java.security.InvalidKeyException)
        clearPin()
        val removed = failure()
        assertEquals(DeviceKeys.LOCK_REMOVED, removed.message)
        assertTrue("${removed.cause}", removed.cause is java.security.InvalidKeyException)
        // Saving again replaces the unusable key.
        setPin()
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
    }

    @Test
    fun aDamagedCredentialIsNotReportedAsALostKeyOrRemovedScreenLock() {
        DeviceKeys.saveToken(context, "credential-a")
        damage(OPEN)
        assertDamaged()

        setPin()
        DeviceKeys.saveToken(context, "credential-b")
        damage(STRICT)
        assertDamaged()
        clearPin()
        // Only where the key survives the lock's removal (Android 15) can the damage still be
        // found; before that the key is gone, which is a removed screen lock.
        if (Build.VERSION.SDK_INT >= 35) assertDamaged()
        else assertEquals(DeviceKeys.LOCK_REMOVED, failure().message)
    }

    private companion object {
        const val PIN = "1111"
        const val STRICT = "pm.v2.sync-token"
        const val OPEN = "pm.v2.sync-token.no-lock"
        val ALIASES = listOf(STRICT, OPEN)
    }
}
