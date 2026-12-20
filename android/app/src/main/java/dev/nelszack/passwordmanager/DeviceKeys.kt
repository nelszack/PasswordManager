package dev.nelszack.passwordmanager

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore keys that wrap secrets saved on this device: per vault, the biometric
 * material (see `biometric_material`), and the sync credential.
 *
 * Both keys need the device unlocked, so nothing they wrap can be decrypted while it is locked.
 * The biometric key also needs a strong biometric for every use and lives in StrongBox where the
 * device has one. A device without a secure lock screen has no locked state, and some Android
 * versions cannot create unlocked-device keys there at all: the sync credential then uses a
 * separate key without that rule ([OPEN_TOKEN_ALIAS]), replaced by the stricter one once a screen
 * lock is set. Biometrics always need a screen lock.
 */
object DeviceKeys {
    /** Names of the current key generation; [retireLegacy] removes earlier ones. */
    private const val PREFS = "device-keys-v2"
    private const val BIOMETRIC_PREFIX = "pm.v2.biometric."
    private const val TOKEN_ALIAS = "pm.v2.sync-token"
    /** The sync key on a device without a secure lock screen: no unlocked-device rule. */
    private const val OPEN_TOKEN_ALIAS = "pm.v2.sync-token.no-lock"

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun alias(vault: String) =
        BIOMETRIC_PREFIX +
            MessageDigest.getInstance("SHA-256").digest(vault.toByteArray()).joinToString("") {
                "%02x".format(it)
            }

    /**
     * Deletes keys and saved data from before keys required an unlocked device. Biometric unlock
     * must be enabled again, and the sync credential saved again.
     */
    fun retireLegacy(context: Context) {
        context.deleteSharedPreferences("device-keys")
        val store = store()
        for (alias in store.aliases().toList())
            if (alias.startsWith("pm.biometric.") || alias == "pm.sync-token")
                store.deleteEntry(alias)
    }

    fun encode(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    fun decode(text: String): ByteArray =
        Base64.decode(text, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(
        alias: String,
        biometric: Boolean,
        unlockedDeviceRequired: Boolean = true,
    ): SecretKey {
        (store().getKey(alias, null) as? SecretKey)?.let {
            return it
        }
        fun spec(strongBox: Boolean): KeyGenParameterSpec {
            val spec =
                KeyGenParameterSpec.Builder(
                        alias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .setKeySize(256)
                    // Unusable while the device is locked, even by this app.
                    .setUnlockedDeviceRequired(unlockedDeviceRequired)
                    .setIsStrongBoxBacked(strongBox)
            if (biometric) {
                spec.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true)
                if (android.os.Build.VERSION.SDK_INT >= 30)
                    spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                else spec.setUserAuthenticationValidityDurationSeconds(-1)
            }
            return spec.build()
        }
        fun generate(strongBox: Boolean) =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(spec(strongBox))
                generateKey()
            }
        if (!biometric) return generate(strongBox = false)
        return try {
            generate(strongBox = true)
        } catch (error: StrongBoxUnavailableException) {
            // No StrongBox on this device: the TEE-backed key is the strongest available.
            generate(strongBox = false)
        }
    }

    fun enabled(context: Context, vault: String) = prefs(context).contains(alias(vault))

    fun disable(context: Context, vault: String) {
        prefs(context).edit().remove(alias(vault)).commit()
        store().deleteEntry(alias(vault))
    }

    fun enable(activity: SecureActivity, vault: String, material: ByteArray, done: () -> Unit) {
        try {
            check(Vault.primaryUnlock) { "Unlock with your original password or key file first" }
            // Before any key exists: without a screen lock and a strong biometric, Keystore
            // would only report a failed key generation.
            requireStrongBiometrics(activity)
            disable(activity, vault)
            val cipher =
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, key(alias(vault), true))
                }
            prompt(activity, "Enable biometric unlock", cipher, onCancel = { material.fill(0) }) {
                approved ->
                try {
                    // Auth-per-use keys cannot process AAD until CryptoObject
                    // authentication succeeds. Doing so earlier poisons the operation.
                    approved.updateAAD(vault.toByteArray())
                    val encrypted = approved.doFinal(material)
                    check(
                        prefs(activity)
                            .edit()
                            .putString(alias(vault), encode(approved.iv) + "." + encode(encrypted))
                            .commit()
                    )
                    done()
                } finally {
                    material.fill(0)
                }
            }
        } catch (error: Exception) {
            material.fill(0)
            throw error
        }
    }

    private const val KEY_GONE = "Biometric key unavailable. Use your original password or key file."

    /**
     * Unlocks with the biometric key. The enrollment is deleted only when it can never work
     * again: its saved data is missing or corrupt, the key is gone, or Android invalidated it (a
     * biometric enrollment changed). A temporary problem, such as strong biometrics being
     * unavailable right now or a lockout, keeps it.
     */
    fun unlock(activity: SecureActivity, vault: String, done: (ByteArray) -> Unit) {
        val (parts, cipher) =
            try {
                val parts =
                    prefs(activity).getString(alias(vault), null)?.split('.')?.takeIf {
                        it.size == 2
                    } ?: throw KeyGone("Biometric unlock is not enabled")
                val secret =
                    store().getKey(alias(vault), null) as? SecretKey
                        ?: throw KeyGone("Biometric key unavailable")
                val iv =
                    try {
                        decode(parts[0])
                    } catch (error: IllegalArgumentException) {
                        throw KeyGone("Biometric data is corrupt", error)
                    }
                parts to
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, iv))
                    }
            } catch (error: Exception) {
                if (error is KeyGone || error is KeyPermanentlyInvalidatedException) {
                    disable(activity, vault)
                    throw IllegalStateException(KEY_GONE, error)
                }
                throw IllegalStateException(
                    "Biometric unlock is unavailable right now. Try again, or use your password or key file.",
                    error,
                )
            }
        prompt(activity, "Unlock vault", cipher) { approved ->
            val material =
                try {
                    approved.updateAAD(vault.toByteArray())
                    approved.doFinal(decode(parts[1]))
                } catch (error: Exception) {
                    // Authenticated, yet the saved secret cannot be decrypted: it never will be.
                    disable(activity, vault)
                    throw IllegalStateException(KEY_GONE, error)
                }
            try {
                done(material)
            } catch (error: Exception) {
                material.fill(0)
                throw error
            }
        }
    }

    /** The enrollment can never unlock again. */
    private class KeyGone(message: String, cause: Throwable? = null) : Exception(message, cause)

    private fun requireStrongBiometrics(context: Context) {
        check(
            BiometricManager.from(context)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        ) {
            "Strong biometrics are unavailable. Set a screen lock and enroll a fingerprint first."
        }
    }

    private fun prompt(
        activity: SecureActivity,
        title: String,
        cipher: Cipher,
        onCancel: () -> Unit = {},
        done: (Cipher) -> Unit,
    ) {
        requireStrongBiometrics(activity)
        var finished = false
        lateinit var observer: DefaultLifecycleObserver
        val complete =
            activity.sessionCallback<BiometricPrompt.AuthenticationResult>(onCancel) { result ->
                done(requireNotNull(result.cryptoObject?.cipher))
            }
        val failure =
            activity.sessionCallback<CharSequence> { message -> error(message.toString()) }
        fun finish(): Boolean {
            if (finished) return false
            finished = true
            activity.lifecycle.removeObserver(observer)
            return true
        }
        val prompt =
            BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        if (finish()) complete(result)
                    }

                    override fun onAuthenticationError(code: Int, message: CharSequence) {
                        if (!finish()) return
                        onCancel()
                        if (
                            code !in
                                setOf(
                                    BiometricPrompt.ERROR_CANCELED,
                                    BiometricPrompt.ERROR_USER_CANCELED,
                                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                                )
                        )
                            failure(message)
                    }
                },
            )
        observer =
            object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    if (finish()) {
                        onCancel()
                        prompt.cancelAuthentication()
                    }
                }
            }
        activity.lifecycle.addObserver(observer)
        try {
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText("Use password or key file")
                    .build(),
                BiometricPrompt.CryptoObject(cipher),
            )
        } catch (error: Exception) {
            finish()
            onCancel()
            throw error
        }
    }

    /**
     * The device is locked, so keys that need it unlocked cannot be used. A sync attempted now
     * fails with this and runs again with the next one after the vault is unlocked.
     */
    class DeviceLocked(cause: Throwable? = null) :
        IllegalStateException("Sync waits until this device is unlocked", cause)

    private fun deviceLocked(context: Context) =
        context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == true

    private fun deviceSecure(context: Context) =
        context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    /**
     * Guards the saved sync credential: settings save it while background sync reads it, and a
     * read may move it to the stricter key. One lock keeps a migration from writing back an
     * older credential over one saved meanwhile, and two migrations from racing key generation.
     */
    private val tokenLock = Any()

    /** Runs just before a migration saves; tests use it to interleave a save or inject a fault. */
    @androidx.annotation.VisibleForTesting @Volatile internal var beforeMigration: (() -> Unit)? = null

    private const val TAG = "PMDeviceKeys"

    /**
     * Saves the sync credential, replacing any saved before. With a secure lock screen its key
     * needs the device unlocked; without one it uses [OPEN_TOKEN_ALIAS], since there is no locked
     * state to wait for and such a device may be unable to create the stricter key.
     */
    fun saveToken(context: Context, token: String) = synchronized(tokenLock) { save(context, token) }

    private fun save(context: Context, token: String) {
        val secure = deviceSecure(context)
        val alias = if (secure) TOKEN_ALIAS else OPEN_TOKEN_ALIAS
        val other = if (secure) OPEN_TOKEN_ALIAS else TOKEN_ALIAS
        // Always a new key: one left from before may no longer decrypt (for example after the
        // screen lock was removed and set again), and the credential it wrapped is replaced.
        store().run { if (containsAlias(alias)) deleteEntry(alias) }
        val cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key(alias, false, unlockedDeviceRequired = secure))
            }
        val bytes = token.toByteArray()
        val encrypted =
            try {
                cipher.doFinal(bytes)
            } finally {
                bytes.fill(0)
            }
        check(
            prefs(context)
                .edit()
                .putString(alias, encode(cipher.iv) + "." + encode(encrypted))
                .remove(other)
                .commit()
        ) { "Could not save the sync credential" }
        // Only once the new copy is saved: one credential, under one key.
        store().run { if (containsAlias(other)) deleteEntry(other) }
    }

    /**
     * Whether the saved sync credential still uses the key without the unlocked-device rule
     * although the device now has a screen lock. Each read retries the move; until it succeeds
     * the credential keeps working, and the sync settings say it is pending.
     */
    fun tokenMigrationPending(context: Context) =
        prefs(context).contains(OPEN_TOKEN_ALIAS) && deviceSecure(context)

    /**
     * The saved sync credential. Throws [DeviceLocked] while the device is locked. One saved
     * without a screen lock moves to the stricter key once the device has one: a failed move is
     * logged and tried again on the next read, and the credential is still returned.
     */
    fun token(context: Context): String =
        synchronized(tokenLock) {
            val token = read(context)
            if (tokenMigrationPending(context)) {
                try {
                    beforeMigration?.invoke()
                    save(context, token)
                } catch (error: Exception) {
                    Log.w(TAG, "Sync credential still on the no-lock key; retrying on the next read", error)
                }
            }
            token
        }

    private fun read(context: Context): String {
        val prefs = prefs(context)
        val alias =
            listOf(TOKEN_ALIAS, OPEN_TOKEN_ALIAS).firstOrNull(prefs::contains)
                ?: error("Save a sync credential first")
        val parts = requireNotNull(prefs.getString(alias, null)).split('.')
        // The key is gone or refuses to decrypt: permanent, since nothing brings it back.
        // Removing the screen lock does this to unlocked-device keys before Android 15, which
        // deletes them; Android 15 keeps them usable.
        fun lost(cause: Throwable? = null) =
            IllegalStateException(
                if (alias == TOKEN_ALIAS && !deviceSecure(context)) LOCK_REMOVED
                else KEY_LOST,
                cause,
            )
        val secret = store().getKey(alias, null) as? SecretKey ?: throw lost()
        if (deviceLocked(context)) throw DeviceLocked()
        val cipher =
            try {
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, decode(parts[0])))
                }
            } catch (error: java.security.InvalidKeyException) {
                // Includes KeyPermanentlyInvalidatedException and UserNotAuthenticatedException.
                if (deviceLocked(context)) throw DeviceLocked(error)
                throw lost(error)
            }
        val bytes =
            try {
                cipher.doFinal(decode(parts[1]))
            } catch (error: javax.crypto.AEADBadTagException) {
                throw IllegalStateException(DAMAGED, error)
            } catch (error: java.security.GeneralSecurityException) {
                // The device locked during the decryption, or a Keystore failure that may pass.
                if (deviceLocked(context)) throw DeviceLocked(error)
                throw IllegalStateException(UNREADABLE, error)
            }
        // A key the last save could not delete; best effort, the next save tries again.
        val other = if (alias == TOKEN_ALIAS) OPEN_TOKEN_ALIAS else TOKEN_ALIAS
        runCatching { store().run { if (containsAlias(other)) deleteEntry(other) } }
            .onFailure { Log.w(TAG, "Could not delete the unused sync credential key", it) }
        return try {
            bytes.toString(Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    internal const val LOCK_REMOVED =
        "The screen lock was removed, so the saved sync credential can no longer be read. Save it again."
    internal const val KEY_LOST =
        "The saved sync credential's key can no longer be used. Save it again."
    internal const val DAMAGED =
        "The saved sync credential is damaged or no longer matches its key. Save it again."
    internal const val UNREADABLE =
        "The saved sync credential could not be read right now. Try again; if this keeps happening, save it again."
}
