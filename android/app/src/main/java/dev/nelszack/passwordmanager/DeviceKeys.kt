package dev.nelszack.passwordmanager

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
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
 * device has one.
 */
object DeviceKeys {
    /** Names of the current key generation; [retireLegacy] removes earlier ones. */
    private const val PREFS = "device-keys-v2"
    private const val BIOMETRIC_PREFIX = "pm.v2.biometric."
    private const val TOKEN_ALIAS = "pm.v2.sync-token"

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

    private fun key(alias: String, biometric: Boolean): SecretKey {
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
                    .setUnlockedDeviceRequired(true)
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

    private fun prompt(
        activity: SecureActivity,
        title: String,
        cipher: Cipher,
        onCancel: () -> Unit = {},
        done: (Cipher) -> Unit,
    ) {
        check(
            BiometricManager.from(activity)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        ) {
            "Strong biometrics are unavailable"
        }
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

    fun saveToken(context: Context, token: String) {
        val cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key(TOKEN_ALIAS, false))
            }
        val encrypted = cipher.doFinal(token.toByteArray())
        check(
            prefs(context)
                .edit()
                .putString(TOKEN_ALIAS, encode(cipher.iv) + "." + encode(encrypted))
                .commit()
        )
    }

    /** The saved sync credential. Throws [DeviceLocked] while the device is locked. */
    fun token(context: Context): String {
        val parts =
            prefs(context).getString(TOKEN_ALIAS, null)?.split('.')
                ?: error("Save a sync credential first")
        val secret =
            store().getKey(TOKEN_ALIAS, null) as? SecretKey
                ?: error("Save the sync credential again")
        if (deviceLocked(context)) throw DeviceLocked()
        val bytes =
            try {
                Cipher.getInstance("AES/GCM/NoPadding")
                    .apply {
                        init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, decode(parts[0])))
                    }
                    .doFinal(decode(parts[1]))
            } catch (error: java.security.GeneralSecurityException) {
                // The device locked between the check and the decryption.
                if (deviceLocked(context)) throw DeviceLocked(error)
                throw error
            }
        return try {
            bytes.toString(Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }
}
