package dev.nelszack.passwordmanager

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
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

    /** Sync keys in Keystore. */
    private fun keys(): List<String> {
        store.load(null)
        return store.aliases().toList().filter { it.startsWith(PREFIX) }
    }

    /** The sync key the saved credential names. */
    private fun current(): String = requireNotNull(prefs.getString(KEY, null))

    /** Asserts one sync key exists, the current one, of the given kind; returns it. */
    private fun only(kind: String): String {
        val alias = current()
        assertTrue(alias, alias.startsWith(kind))
        assertEquals(listOf(alias), keys())
        return alias
    }

    private fun clean() {
        prefs.edit().clear().commit()
        store.load(null)
        for (alias in store.aliases().toList())
            if (alias.startsWith(PREFIX) || alias == "pm.sync-token") store.deleteEntry(alias)
    }

    private fun failure(): Throwable =
        runCatching { DeviceKeys.token(context) }.exceptionOrNull()
            ?: throw AssertionError("Reading the credential must fail")

    private fun assertFailure(message: String, cause: Class<*>?) {
        val error = failure()
        assertEquals(message, error.message)
        if (cause == null) assertNull("${error.cause}", error.cause)
        else assertTrue("${error.cause}", cause.isInstance(error.cause))
    }

    /** Replaces the current sync key with one made by [spec]. */
    private fun replaceKey(spec: (String) -> KeyGenParameterSpec.Builder) {
        val alias = current()
        store.deleteEntry(alias)
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                spec(alias)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }

    /** The sync key the preferences file on disk names, read past the in-memory copy. */
    private fun diskAlias(): String? =
        Regex("name=\"$KEY\">([^<]*)<")
            .find(java.io.File(context.dataDir, "shared_prefs/device-keys-v2.xml").readText())
            ?.groupValues
            ?.get(1)

    /** Saving [token] must fail with the save's own message. */
    private fun assertSaveFails(token: String) {
        val error = runCatching { DeviceKeys.saveToken(context, token) }.exceptionOrNull()
        assertEquals("Could not save the sync credential", error?.message)
    }

    private fun damage() {
        val (iv, data) = prefs.getString(DATA, null)!!.split('.')
        val bytes = DeviceKeys.decode(data).also { it[0] = (it[0].toInt() xor 1).toByte() }
        check(prefs.edit().putString(DATA, iv + "." + DeviceKeys.encode(bytes)).commit())
    }

    @Before
    fun noScreenLock() {
        // Every test starts from no lock, so none skips the paths that set or remove one.
        assertFalse("Run on an emulator without a screen lock", keyguard.isDeviceSecure)
        clean()
    }

    @After
    fun restore() {
        DeviceKeys.testHook = null
        DeviceKeys.testCommit = null
        pin?.let { runCatching { clearPin() } }
        // A successful commit settles anything a failed one left for the next test.
        runCatching { DeviceKeys.saveToken(context, "settle") }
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
        only(OPEN)
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))

        setPin()
        assertTrue(DeviceKeys.tokenMigrationPending(context))
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))
        val first = only(STRICT)
        assertEquals("credential-a", DeviceKeys.token(context))
        // Every save makes a new key and deletes the previous one.
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
        assertNotEquals(first, only(STRICT))
    }

    @Test
    fun aMigrationNeverOverwritesACredentialSavedMeanwhile() {
        DeviceKeys.saveToken(context, "credential-a")
        setPin()
        var saver: Thread? = null
        DeviceKeys.testHook = { stage ->
            if (stage == DeviceKeys.Stage.MIGRATE) {
                DeviceKeys.testHook = null
                // Settings save a new credential while sync is about to move the old one.
                // Unserialised, the save finishes here and the migration then writes the old
                // credential back.
                saver = Thread { DeviceKeys.saveToken(context, "credential-b") }.apply { start() }
                saver!!.join(1500)
            }
        }
        assertEquals("credential-a", DeviceKeys.token(context))
        saver!!.join(10_000)
        assertFalse(saver!!.isAlive)
        assertEquals("credential-b", DeviceKeys.token(context))
        only(STRICT)
    }

    @Test
    fun aFailedMigrationKeepsTheCredentialWorkingAndIsRetriedOnTheNextRead() {
        DeviceKeys.saveToken(context, "credential-a")
        val open = only(OPEN)
        setPin()
        for (stage in DeviceKeys.Stage.values()) {
            // Before the migration starts, and after it made the new key and ciphertext.
            DeviceKeys.testHook = {
                if (it == stage) throw java.security.ProviderException("injected at $it")
            }
            assertEquals("credential-a", DeviceKeys.token(context))
            assertTrue(DeviceKeys.tokenMigrationPending(context))
            assertEquals(open, only(OPEN))
        }
        DeviceKeys.testHook = null
        assertEquals("credential-a", DeviceKeys.token(context))
        assertFalse(DeviceKeys.tokenMigrationPending(context))
        only(STRICT)
    }

    @Test
    fun aFailedSaveKeepsThePreviousCredentialAndItsKey() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        val previous = only(STRICT)
        val data = prefs.getString(DATA, null)
        // The new key and ciphertext exist; committing them fails (the phone locking while
        // the connection is tested would fail the same way, earlier).
        DeviceKeys.testHook = {
            if (it == DeviceKeys.Stage.COMMIT) throw java.security.ProviderException("injected")
        }
        val error = runCatching { DeviceKeys.saveToken(context, "credential-b") }.exceptionOrNull()
        assertTrue("$error", error is java.security.ProviderException)
        DeviceKeys.testHook = null
        assertEquals(previous, only(STRICT))
        assertEquals(data, prefs.getString(DATA, null))
        assertEquals("credential-a", DeviceKeys.token(context))
    }

    @Test
    fun aCommitReportingFailureAfterItsWriteLandedIsRolledBack() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        val previous = only(STRICT)
        // SharedPreferences can report failure (an interrupted wait) although the write lands.
        DeviceKeys.testCommit = { kind, editor ->
            editor.commit().takeIf { kind == DeviceKeys.Commit.ROLLBACK } ?: false
        }
        assertSaveFails("credential-b")
        DeviceKeys.testCommit = null
        assertEquals(previous, diskAlias())
        assertEquals(previous, only(STRICT))
        assertEquals("credential-a", DeviceKeys.token(context))
    }

    @Test
    fun aFailedRollbackKeepsBothKeysUntilACommitSettlesThem() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        val previous = only(STRICT)
        // The save's write lands but reports failure, and pointing back fails too: disk names
        // the new key, which must survive.
        DeviceKeys.testCommit = { kind, editor ->
            if (kind == DeviceKeys.Commit.SAVE) editor.commit()
            false
        }
        assertSaveFails("credential-b")
        DeviceKeys.testCommit = null
        val landed = requireNotNull(diskAlias())
        assertNotEquals(previous, landed)
        assertEquals(landed, current())
        assertEquals(setOf(previous, landed), keys().toSet())
        // Reading does not clean up while it is unsettled.
        assertEquals("credential-b", DeviceKeys.token(context))
        assertEquals(setOf(previous, landed), keys().toSet())
        // A successful save settles it, and only then are the other keys deleted.
        DeviceKeys.saveToken(context, "credential-c")
        assertEquals(current(), diskAlias())
        only(STRICT)
        assertEquals("credential-c", DeviceKeys.token(context))
    }

    @Test
    fun aCommitThatThrowsWithoutWritingKeepsThePreviousKeyOnDisk() {
        DeviceKeys.saveToken(context, "credential-a")
        val previous = only(OPEN)
        // Neither commit writes: disk still names the previous key, which must survive, and
        // so must the new one in case the write lands later.
        DeviceKeys.testCommit = { _, _ -> throw java.io.IOException("injected") }
        assertSaveFails("credential-b")
        DeviceKeys.testCommit = null
        assertEquals(previous, diskAlias())
        assertEquals(previous, current())
        assertEquals(2, keys().size)
        assertTrue(previous in keys())
        assertEquals("credential-a", DeviceKeys.token(context))
        assertEquals(2, keys().size)
        DeviceKeys.saveToken(context, "credential-b")
        only(OPEN)
        assertEquals("credential-b", DeviceKeys.token(context))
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
        val strict = only(STRICT)
        clearPin()
        if (Build.VERSION.SDK_INT >= 35) {
            assertEquals("credential-a", DeviceKeys.token(context))
        } else {
            assertFalse(strict in keys())
            assertFailure(DeviceKeys.LOCK_REMOVED, null)
        }
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
        only(OPEN)
    }

    @Test
    fun aMissingKeyAsksToSaveAgain() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        store.deleteEntry(current())
        assertFailure(DeviceKeys.KEY_LOST, null)
        clearPin()
        assertFailure(DeviceKeys.LOCK_REMOVED, null)
    }

    @Test
    fun aKeyNeedingAuthenticationIsTemporaryUntilTheLockIsRemoved() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        // A key that needs a screen-lock authentication within the last second.
        replaceKey {
            KeyGenParameterSpec.Builder(
                    it,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(1, KeyProperties.AUTH_DEVICE_CREDENTIAL)
        }
        // Setting the PIN counts as an authentication; let its one second pass.
        Thread.sleep(2500)
        assertFailure(DeviceKeys.UNREADABLE, UserNotAuthenticatedException::class.java)
        // Removing the lock invalidates such keys for good: Keystore reports that, or the key
        // is gone. Either way the credential must be saved again.
        clearPin()
        val error = failure()
        assertEquals(DeviceKeys.LOCK_REMOVED, error.message)
        assertTrue(
            "${error.cause}",
            error.cause == null || error.cause is KeyPermanentlyInvalidatedException,
        )
    }

    @Test
    fun otherKeystoreRefusalsAreTemporary() {
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        // Keystore refuses this key for decryption with a plain InvalidKeyException.
        replaceKey { KeyGenParameterSpec.Builder(it, KeyProperties.PURPOSE_ENCRYPT) }
        val error = failure()
        assertEquals(DeviceKeys.UNREADABLE, error.message)
        assertTrue("${error.cause}", error.cause is InvalidKeyException)
        assertFalse("${error.cause}", error.cause is KeyPermanentlyInvalidatedException)
        // Saving again replaces it.
        DeviceKeys.saveToken(context, "credential-b")
        assertEquals("credential-b", DeviceKeys.token(context))
        only(STRICT)
    }

    /** Keystore's failures, shaped as AOSP reports them when loading or using a key. */
    @Test
    fun onlyAKeyThatCanNeverWorkAgainCountsAsLost() {
        val invalidated = KeyPermanentlyInvalidatedException()
        assertTrue(DeviceKeys.permanentKeyLoss(invalidated))
        assertTrue(DeviceKeys.permanentKeyLoss(InvalidKeyException("wrapped", invalidated)))
        // AndroidKeyStoreSpi.engineGetKey: an invalidated key becomes a cause-less
        // UnrecoverableKeyException carrying only the message.
        assertTrue(DeviceKeys.permanentKeyLoss(UnrecoverableKeyException(invalidated.message)))
        assertFalse(DeviceKeys.permanentKeyLoss(UserNotAuthenticatedException()))
        assertFalse(DeviceKeys.permanentKeyLoss(java.security.ProviderException("busy")))

        // A real Keystore failure (a key without the decrypt purpose), with its numeric code.
        setPin()
        DeviceKeys.saveToken(context, "credential-a")
        replaceKey { KeyGenParameterSpec.Builder(it, KeyProperties.PURPOSE_ENCRYPT) }
        store.load(null)
        val refused =
            runCatching {
                    javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                        .init(
                            javax.crypto.Cipher.DECRYPT_MODE,
                            store.getKey(current(), null),
                            javax.crypto.spec.GCMParameterSpec(128, ByteArray(12)),
                        )
                }
                .exceptionOrNull()
        assertTrue("$refused", refused is InvalidKeyException)
        val keystore =
            generateSequence(refused) { it.cause }
                .filterIsInstance<android.security.KeyStoreException>()
                .first()
        assertFalse(DeviceKeys.permanentKeystoreError(keystore.numericErrorCode))
        assertFalse(DeviceKeys.permanentKeyLoss(refused!!))
        // engineGetKey's other failures keep their Keystore cause: possibly temporary.
        assertFalse(
            DeviceKeys.permanentKeyLoss(
                UnrecoverableKeyException("Failed to obtain information about key").apply {
                    initCause(keystore)
                }
            )
        )

        // Codes for a key that is gone or corrupted (VALUE_CORRUPTED), and some that may pass.
        val codes = android.security.KeyStoreException::class.java
        for (code in listOf("ERROR_KEY_DOES_NOT_EXIST", "ERROR_KEY_CORRUPTED"))
            assertTrue(code, DeviceKeys.permanentKeystoreError(codes.getField(code).getInt(null)))
        for (code in
            listOf(
                "ERROR_INTERNAL_SYSTEM_ERROR",
                "ERROR_KEYSTORE_FAILURE",
                "ERROR_KEYMINT_FAILURE",
                "ERROR_USER_AUTHENTICATION_REQUIRED",
                "ERROR_PERMISSION_DENIED",
                "ERROR_OTHER",
            ))
            assertFalse(code, DeviceKeys.permanentKeystoreError(codes.getField(code).getInt(null)))
    }

    @Test
    fun aDamagedCredentialIsNotReportedAsALostKeyOrRemovedScreenLock() {
        DeviceKeys.saveToken(context, "credential-a")
        damage()
        assertFailure(DeviceKeys.DAMAGED, AEADBadTagException::class.java)

        setPin()
        DeviceKeys.saveToken(context, "credential-b")
        damage()
        assertFailure(DeviceKeys.DAMAGED, AEADBadTagException::class.java)
        clearPin()
        // Only where the key survives the lock's removal (Android 15) can the damage still be
        // found; before that the key is gone, which is a removed screen lock.
        if (Build.VERSION.SDK_INT >= 35) assertFailure(DeviceKeys.DAMAGED, AEADBadTagException::class.java)
        else assertFailure(DeviceKeys.LOCK_REMOVED, null)
    }

    private companion object {
        const val PIN = "1111"
        const val PREFIX = "pm.v2.sync-token"
        const val STRICT = "pm.v2.sync-token.strict."
        const val OPEN = "pm.v2.sync-token.open."
        const val KEY = "sync-token-alias"
        const val DATA = "sync-token"
    }
}
