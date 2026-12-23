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
 * separate key without that rule ([OPEN_TOKEN]), replaced by the stricter one once a screen lock
 * is set. Biometrics always need a screen lock.
 */
object DeviceKeys {
    /** Names of the current key generation; [retireLegacy] removes earlier ones. */
    private const val PREFS = "device-keys-v2"
    private const val BIOMETRIC_PREFIX = "pm.v2.biometric."
    /**
     * Every save makes a new sync key under a fresh alias with one of these prefixes, and deletes
     * the previous key only once the new one is in use. [STRICT_TOKEN] keys need the device
     * unlocked; [OPEN_TOKEN] keys, for a device without a secure lock screen, do not.
     */
    private const val TOKEN_PREFIX = "pm.v2.sync-token"
    private const val STRICT_TOKEN = "$TOKEN_PREFIX.strict."
    private const val OPEN_TOKEN = "$TOKEN_PREFIX.open."
    /** Preferences holding the current sync key's alias and the credential it wraps. */
    private const val TOKEN_KEY = "sync-token-alias"
    private const val TOKEN_DATA = "sync-token"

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

    /**
     * Debug builds only: called at the named [Stage] so instrumentation tests can interleave a
     * save or inject a failure. Release builds compile the calls out.
     */
    @androidx.annotation.VisibleForTesting @Volatile internal var testHook: ((Stage) -> Unit)? = null

    internal enum class Stage {
        /** A read is about to move the credential to the stricter key. */
        MIGRATE,
        /** A save made its new key and ciphertext, and is about to commit them. */
        COMMIT,
    }

    private fun hook(stage: Stage) {
        if (BuildConfig.DEBUG) testHook?.invoke(stage)
    }

    /**
     * Debug builds only: replaces the named [Commit], so instrumentation tests can make one report
     * failure after its write landed, or without writing. Release builds compile it out.
     */
    @androidx.annotation.VisibleForTesting
    @Volatile
    internal var testCommit: ((Commit, android.content.SharedPreferences.Editor) -> Boolean)? = null

    internal enum class Commit {
        /** A save's new alias and ciphertext. */
        SAVE,
        /** Pointing back at the previous credential after that commit failed. */
        ROLLBACK,
    }

    /** Commits [editor]; false when it reports failure or throws (its write may still land). */
    private fun commit(kind: Commit, editor: android.content.SharedPreferences.Editor): Boolean {
        val seam = if (BuildConfig.DEBUG) testCommit else null
        return try {
            seam?.invoke(kind, editor) ?: editor.commit()
        } catch (error: Exception) {
            Log.w(TAG, "Committing the sync credential failed ($kind)", error)
            false
        }
    }

    /**
     * Set while a failed commit may have left the preferences on disk differing from those in
     * memory: either may name the sync key in use, so no sync key is deleted. A later successful
     * commit writes the whole file, which makes the two agree again; a new process reads the
     * file and starts settled. Guarded by [tokenLock].
     */
    private var unsettled = false

    private const val TAG = "PMDeviceKeys"

    /**
     * Saves the sync credential, replacing any saved before. With a secure lock screen its key
     * needs the device unlocked; without one it uses an [OPEN_TOKEN] key, since there is no
     * locked state to wait for and such a device may be unable to create the stricter key.
     *
     * The new credential gets a new key; the previous key and credential stay until the new pair
     * is committed, so a failed save leaves the previous credential readable.
     */
    fun saveToken(context: Context, token: String) = synchronized(tokenLock) { save(context, token) }

    private fun save(context: Context, token: String) {
        val secure = deviceSecure(context)
        val prefs = prefs(context)
        val previousKey = prefs.getString(TOKEN_KEY, null)
        val previousData = prefs.getString(TOKEN_DATA, null)
        val alias = (if (secure) STRICT_TOKEN else OPEN_TOKEN) + encode(randomBytes(12))
        val data =
            try {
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
                hook(Stage.COMMIT)
                encode(cipher.iv) + "." + encode(encrypted)
            } catch (error: Throwable) {
                // Nothing was written, so nothing names the new key.
                runCatching { store().run { if (containsAlias(alias)) deleteEntry(alias) } }
                    .onFailure { Log.w(TAG, "Could not delete the unsaved sync credential key", it) }
                throw error
            }
        val saved = prefs.edit().putString(TOKEN_KEY, alias).putString(TOKEN_DATA, data)
        if (commit(Commit.SAVE, saved)) {
            unsettled = false
            // Only now: one credential, under one key.
            deleteOtherTokenKeys(alias)
            return
        }
        // The write may still land, and memory already names the new key. Point both back at
        // the previous credential; only once that commit succeeds is the new key unreferenced.
        unsettled = true
        val back =
            prefs.edit().apply {
                if (previousKey == null) remove(TOKEN_KEY).remove(TOKEN_DATA)
                else putString(TOKEN_KEY, previousKey).putString(TOKEN_DATA, previousData)
            }
        if (commit(Commit.ROLLBACK, back)) {
            unsettled = false
            deleteOtherTokenKeys(previousKey)
        } else {
            // Disk may name either key: keep both until a later commit settles it.
            Log.w(TAG, "Could not settle a failed sync credential save; keeping both keys")
        }
        throw IllegalStateException("Could not save the sync credential")
    }

    private fun randomBytes(size: Int) = ByteArray(size).also { java.security.SecureRandom().nextBytes(it) }

    /**
     * Deletes sync keys other than [current] (all of them for null): the previous one, or any a
     * crash or failed save left. Nothing while [unsettled].
     */
    private fun deleteOtherTokenKeys(current: String?) {
        if (unsettled) return
        runCatching {
                val store = store()
                for (alias in store.aliases().toList())
                    if (alias.startsWith(TOKEN_PREFIX) && alias != current) store.deleteEntry(alias)
            }
            .onFailure { Log.w(TAG, "Could not delete an unused sync credential key", it) }
    }

    /**
     * Whether the saved sync credential still uses a key without the unlocked-device rule
     * although the device now has a screen lock. Each read retries the move; until it succeeds
     * the credential keeps working, and the sync settings say it is pending.
     */
    fun tokenMigrationPending(context: Context) =
        prefs(context).getString(TOKEN_KEY, null)?.startsWith(OPEN_TOKEN) == true &&
            deviceSecure(context)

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
                    hook(Stage.MIGRATE)
                    save(context, token)
                } catch (error: Exception) {
                    Log.w(TAG, "Sync credential still on the no-lock key; retrying on the next read", error)
                }
            }
            token
        }

    private fun read(context: Context): String {
        val prefs = prefs(context)
        val alias = prefs.getString(TOKEN_KEY, null) ?: error("Save a sync credential first")
        val parts = requireNotNull(prefs.getString(TOKEN_DATA, null)).split('.')
        fun fail(cause: Throwable?): Exception = readFailure(context, alias, cause)
        val bytes =
            try {
                val secret = store().getKey(alias, null) as? SecretKey ?: throw fail(null)
                if (deviceLocked(context)) throw DeviceLocked()
                Cipher.getInstance("AES/GCM/NoPadding")
                    .apply {
                        init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, decode(parts[0])))
                    }
                    .doFinal(decode(parts[1]))
            } catch (error: java.security.GeneralSecurityException) {
                throw fail(error)
            } catch (error: java.io.IOException) {
                throw fail(error)
            }
        deleteOtherTokenKeys(alias)
        return try {
            bytes.toString(Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Why the credential under [alias] could not be read. [cause] is null for a missing key.
     * Only a missing, permanently invalidated or corrupted key means saving again; anything else
     * Keystore reports (failures it wraps in InvalidKeyException or UnrecoverableKeyException, or
     * a key that wants a fresh authentication) may pass.
     */
    private fun readFailure(context: Context, alias: String, cause: Throwable?): Exception =
        when {
            // The device locked before or during the decryption.
            deviceLocked(context) -> DeviceLocked(cause)
            cause is javax.crypto.AEADBadTagException -> IllegalStateException(DAMAGED, cause)
            cause == null || permanentKeyLoss(cause) ->
                IllegalStateException(
                    // Removing the screen lock does this to unlocked-device keys before Android
                    // 15, which deletes them; Android 15 keeps them usable.
                    if (alias.startsWith(STRICT_TOKEN) && !deviceSecure(context)) LOCK_REMOVED
                    else KEY_LOST,
                    cause,
                )
            else -> IllegalStateException(UNREADABLE, cause)
        }

    /**
     * Whether [error] says the key is gone for good, possibly wrapped: Keystore reports a
     * permanently invalidated key, or a code from [permanentKeystoreError].
     *
     * Loading a key (AOSP AndroidKeyStoreSpi.engineGetKey) turns KeyPermanentlyInvalidatedException
     * into an UnrecoverableKeyException with its message and no cause, while its other failures
     * keep their Keystore cause; the few other cause-less ones are keys this app never makes,
     * equally unusable.
     */
    internal fun permanentKeyLoss(error: Throwable): Boolean =
        generateSequence(error) { it.cause.takeIf { cause -> cause !== it } }.take(8).any {
            it is KeyPermanentlyInvalidatedException ||
                (it is java.security.UnrecoverableKeyException && it.cause == null) ||
                (android.os.Build.VERSION.SDK_INT >= 33 &&
                    it is android.security.KeyStoreException &&
                    permanentKeystoreError(it.numericErrorCode))
        }

    /** Keystore error codes for a key that will never work again: gone, or corrupted. */
    internal fun permanentKeystoreError(code: Int) =
        android.os.Build.VERSION.SDK_INT >= 33 &&
            (code == android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST ||
                code == android.security.KeyStoreException.ERROR_KEY_CORRUPTED)

    internal const val LOCK_REMOVED =
        "The screen lock was removed, so the saved sync credential can no longer be read. Save it again."
    internal const val KEY_LOST =
        "The saved sync credential's key can no longer be used. Save it again."
    internal const val DAMAGED =
        "The saved sync credential is damaged or no longer matches its key. Save it again."
    internal const val UNREADABLE =
        "The saved sync credential could not be read right now. Try again; if this keeps happening, save it again."
}
