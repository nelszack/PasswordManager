package dev.nelszack.passwordmanager

import android.content.ComponentName
import android.content.pm.ApplicationInfo
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MobileIntegrationTest {
    @Test
    fun installedAppProtectsScreensAndSystemServiceEntryPoints() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertEquals(0, context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
        val manager = context.packageManager
        assertEquals(
            "android.permission.BIND_AUTOFILL_SERVICE",
            manager
                .getServiceInfo(ComponentName(context, VaultAutofillService::class.java), 0)
                .permission,
        )
        if (android.os.Build.VERSION.SDK_INT >= 34)
            assertEquals(
                "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
                manager
                    .getServiceInfo(ComponentName(context, VaultCredentialService::class.java), 0)
                    .permission,
            )
        assertTrue(
            CallerIdentity.appOrigin(context, context.packageName)
                .startsWith("androidapp://${context.packageName}/")
        )
        assertFalse(CallerIdentity.trustedBrowser(context, context.packageName))
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        var stopped: MainActivity? = null
        scenario.onActivity { activity ->
            assertTrue(
                activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
            )
            stopped = activity
        }
        scenario.close()
        instrumentation.waitForIdleSync()
        drainWorker()
        // Simulate a delayed authentication callback arriving after onStop.
        val ran = java.util.concurrent.atomic.AtomicBoolean(false)
        instrumentation.runOnMainSync {
            requireNotNull(stopped).task({ ran.set(true) }) {}
        }
        drainWorker()
        assertFalse("Stopped activities must not run late authentication work", ran.get())
    }

    /** Uses the app's real device-key storage, so it runs on an emulator only. */
    @Test
    fun syncCredentialKeyFollowsTheScreenLockAndLegacyKeysAreRetired() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val keyguard = context.getSystemService(android.app.KeyguardManager::class.java)
        val store = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val legacyPrefs = java.io.File(context.dataDir, "shared_prefs/device-keys.xml")
        val strict = "pm.v2.sync-token"
        val open = "pm.v2.sync-token.no-lock"
        fun shell(command: String) =
            instrumentation.uiAutomation.executeShellCommand(command).use {
                android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes().decodeToString()
            }
        fun reload() = store.load(null)
        // A PIN this test sets on the emulator, and so must clear again.
        var pin: String? = null
        try {
            // What an earlier version left: a key without the unlocked-device rule, and its data.
            javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
                init(
                    android.security.keystore.KeyGenParameterSpec.Builder(
                            "pm.sync-token",
                            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or
                                android.security.keystore.KeyProperties.PURPOSE_DECRYPT,
                        )
                        .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(
                            android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE
                        )
                        .build()
                )
                generateKey()
            }
            check(
                context
                    .getSharedPreferences("device-keys", android.content.Context.MODE_PRIVATE)
                    .edit()
                    .putString("sync-token", "legacy.data")
                    .commit()
            )
            assertTrue(store.containsAlias("pm.sync-token") && legacyPrefs.exists())
            DeviceKeys.retireLegacy(context)
            assertFalse(store.containsAlias("pm.sync-token"))
            assertFalse(legacyPrefs.exists())
            assertFalse(keyguard.isDeviceLocked)

            if (!keyguard.isDeviceSecure) {
                // No screen lock (CI and the local emulator): the credential is still saved,
                // under the key without the unlocked-device rule.
                DeviceKeys.saveToken(context, "synthetic-device-credential")
                reload()
                assertTrue(store.containsAlias(open))
                assertFalse(store.containsAlias(strict))
                assertEquals("synthetic-device-credential", DeviceKeys.token(context))
                // Setting a screen lock moves it to the stricter key on the next read.
                shell("locksettings set-pin 1111")
                pin = "1111"
                assertTrue("The emulator must accept a test PIN", keyguard.isDeviceSecure)
                assertFalse(keyguard.isDeviceLocked)
                assertEquals("synthetic-device-credential", DeviceKeys.token(context))
                reload()
                assertTrue(store.containsAlias(strict))
                assertFalse(store.containsAlias(open))
            } else {
                DeviceKeys.saveToken(context, "synthetic-device-credential")
                reload()
                assertTrue(store.containsAlias(strict))
            }
            // With a screen lock the key needs the device unlocked; unlocked, it works.
            assertEquals("synthetic-device-credential", DeviceKeys.token(context))
            DeviceKeys.saveToken(context, "synthetic-device-credential-2")
            assertEquals("synthetic-device-credential-2", DeviceKeys.token(context))

            pin?.let {
                // Removing the lock again: the credential still reads, or the app says why it
                // must be saved again. API 34 deletes the key, API 35 keeps one that cannot
                // decrypt; both must end in the same message, never a raw Keystore failure.
                shell("locksettings clear --old $it")
                pin = null
                assertFalse(keyguard.isDeviceSecure)
                runCatching { DeviceKeys.token(context) }
                    .onSuccess { assertEquals("synthetic-device-credential-2", it) }
                    .onFailure { error ->
                        assertTrue("$error", error is IllegalStateException)
                        assertTrue(
                            "$error",
                            error.message.orEmpty().startsWith("The screen lock was removed"),
                        )
                    }
                // Saving again works without a screen lock.
                DeviceKeys.saveToken(context, "synthetic-device-credential-3")
                assertEquals("synthetic-device-credential-3", DeviceKeys.token(context))
                reload()
                assertTrue(store.containsAlias(open))
                assertFalse(store.containsAlias(strict))
            }
        } finally {
            pin?.let { shell("locksettings clear --old $it") }
            context
                .getSharedPreferences("device-keys-v2", android.content.Context.MODE_PRIVATE)
                .edit()
                .remove(strict)
                .remove(open)
                .commit()
            reload()
            for (alias in listOf("pm.sync-token", strict, open))
                if (store.containsAlias(alias)) store.deleteEntry(alias)
        }
    }

    @Test
    fun jniVaultAndPasskeySurviveLockAndVerifyWithAndroidCrypto() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        drainWorker()
        Vault.context = context
        Vault.request("lock")
        val created = SyntheticKeys.create("Cedar-Lantern-Quartz-9274!")
        try {
            Vault.command(
                VaultCommands.add(
                    "Synthetic login",
                    "alice",
                    "synthetic-secret",
                    listOf("https://example.com"),
                )
            )
            val options =
                JSONObject(
                    """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
                )
            val registered =
                Vault.json(
                    "passkey_create",
                    "request" to options,
                    "origin" to "https://example.com",
                )
            val att =
                DeviceKeys.decode(
                    registered.getJSONObject("response").getString("attestationObject")
                )
            // Decode the fixed 'none' attestation's authData byte string, then
            // reconstruct the public key strictly from the emitted COSE key.
            val marker = "authData".toByteArray()
            val start =
                (0..att.size - marker.size).first { index ->
                    marker.indices.all { att[index + it] == marker[it] }
                } + marker.size
            assertEquals(0x58, att[start].toInt() and 255)
            val auth = att.copyOfRange(start + 2, start + 2 + (att[start + 1].toInt() and 255))
            val credentialLength = ((auth[53].toInt() and 255) shl 8) or (auth[54].toInt() and 255)
            val cose = auth.copyOfRange(55 + credentialLength, auth.size)
            assertEquals(77, cose.size)
            val x = BigInteger(1, cose.copyOfRange(10, 42))
            val y = BigInteger(1, cose.copyOfRange(45, 77))
            val parameters =
                AlgorithmParameters.getInstance("EC")
                    .apply { init(ECGenParameterSpec("secp256r1")) }
                    .getParameterSpec(java.security.spec.ECParameterSpec::class.java)
            val publicKey =
                KeyFactory.getInstance("EC")
                    .generatePublic(ECPublicKeySpec(ECPoint(x, y), parameters))
            Vault.request("lock")
            assertThrows(IllegalStateException::class.java) {
                Vault.command(VaultCommands.search())
            }
            SyntheticKeys.unlock(created.getString("vault"), "Cedar-Lantern-Quartz-9274!")
            val keys = Vault.request("passkeys") as JSONArray
            assertEquals(1, keys.length())
            val id = keys.getJSONObject(0).getLong("id")
            assertFalse(
                Vault.commandJson(VaultCommands.item(id))
                    .getJSONArray("fields")
                    .toString()
                    .contains("private_key")
            )
            val request =
                JSONObject()
                    .put("rpId", "example.com")
                    .put("challenge", DeviceKeys.encode(ByteArray(32) { 7 }))
            val response =
                Vault.json(
                        "passkey_get",
                        "id" to id,
                        "request" to request,
                        "origin" to "https://example.com",
                    )
                    .getJSONObject("response")
            val clientHash =
                MessageDigest.getInstance("SHA-256")
                    .digest(DeviceKeys.decode(response.getString("clientDataJSON")))
            val verifier =
                Signature.getInstance("SHA256withECDSA").apply {
                    initVerify(publicKey)
                    update(DeviceKeys.decode(response.getString("authenticatorData")))
                    update(clientHash)
                }
            assertTrue(verifier.verify(DeviceKeys.decode(response.getString("signature"))))
            val browserHash = ByteArray(32) { 11 }
            val delegated =
                Vault.json(
                        "passkey_get",
                        "id" to id,
                        "request" to request,
                        "origin" to "https://example.com",
                        "client_hash" to DeviceKeys.encode(browserHash),
                    )
                    .getJSONObject("response")
            assertEquals(
                DeviceKeys.encode("{}".toByteArray()),
                delegated.getString("clientDataJSON"),
            )
            val browserVerifier =
                Signature.getInstance("SHA256withECDSA").apply {
                    initVerify(publicKey)
                    update(DeviceKeys.decode(delegated.getString("authenticatorData")))
                    update(browserHash)
                }
            assertTrue(browserVerifier.verify(DeviceKeys.decode(delegated.getString("signature"))))
            assertThrows(IllegalStateException::class.java) {
                Vault.request(
                    "passkey_get",
                    "id" to id,
                    "request" to request,
                    "origin" to "https://evil.com",
                )
            }
            val (_, material) = Vault.keyReply("biometric_material")
            Vault.request("lock")
            Vault.requestWithKey("biometric_unlock", material, "vault" to created.getString("vault"))
            assertTrue(material.all { it == 0.toByte() })
            assertThrows(IllegalStateException::class.java) { Vault.keyReply("biometric_material") }
        } finally {
            Vault.request("lock")
            context.filesDir.resolve("vaults").resolve(created.getString("vault")).delete()
        }
    }

    /**
     * Attachments added, viewed and removed through the bridge are encrypted blobs in the app's
     * private storage, read back after a lock, and collected once removed.
     */
    @Test
    fun attachmentsAreAppPrivateBlobsAcrossLockAndRemoval() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        drainWorker()
        Vault.context = context
        Vault.request("lock")
        val password = "Cedar-Lantern-Quartz-9274!"
        val created = SyntheticKeys.create(password)
        val name = created.getString("vault")
        val vaults = context.filesDir.resolve("vaults")
        val blobs = vaults.resolve("$name.storage").resolve("blobs")
        try {
            Vault.command(VaultCommands.add("Synthetic holder", "alice", "synthetic-secret"))
            val content = ByteArray(300_000) { (it % 251).toByte() }
            val revision = Vault.commandJson(VaultCommands.item(1L)).getLong("revision")
            Vault.transfer(
                    "attachment_add",
                    content.copyOf(),
                    "id" to 1L,
                    "name" to "scan.png",
                    "expected_revision" to revision,
                )
                .wipe()
            val listed = Vault.commandJson(VaultCommands.item(1L)).getJSONArray("attachments")
            assertEquals(1, listed.length())
            assertEquals(content.size.toLong(), listed.getJSONObject(0).getLong("size"))
            val files = blobs.listFiles().orEmpty()
            assertEquals(1, files.size)
            assertEquals(content.size + 48L, files[0].length())
            assertFalse(
                "Blob files hold no plaintext",
                String(files[0].readBytes(), Charsets.ISO_8859_1)
                    .contains(String(content.copyOfRange(1000, 1100), Charsets.ISO_8859_1)),
            )
            // An edit next to the attachment leaves its blob untouched.
            val modified = files[0].lastModified()
            Vault.command(VaultCommands.update(1L, "Renamed holder", "alice", "edited-secret"))
            assertEquals(modified, blobs.listFiles().orEmpty().single().lastModified())
            Vault.request("lock")
            SyntheticKeys.unlock(name, password)
            val read =
                Vault.transfer("attachment_data", null, "id" to 1L, "name" to "SCAN.png")
                    .takeBytes()
            assertArrayEquals(content, read)
            read.fill(0)
            Vault.command(VaultCommands.removeAttachment(1L, "scan.png"))
            assertEquals(0, blobs.listFiles().orEmpty().size)
            assertEquals(
                0,
                Vault.commandJson(VaultCommands.item(1L)).getJSONArray("attachments").length(),
            )
        } finally {
            Vault.request("lock")
            vaults.resolve(name).delete()
            vaults.resolve("$name.storage").deleteRecursively()
            vaults.resolve(name.removeSuffix(".enc") + ".snapshot").delete()
        }
    }

    private fun drainWorker() {
        val drained = java.util.concurrent.CountDownLatch(1)
        Vault.worker.execute { drained.countDown() }
        check(drained.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
            "Vault worker did not settle"
        }
    }
}
