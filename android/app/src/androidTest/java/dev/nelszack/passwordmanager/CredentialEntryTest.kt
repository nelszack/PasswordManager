package dev.nelszack.passwordmanager

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.view.ContextThemeWrapper
import android.widget.EditText
import android.widget.LinearLayout
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Secret fields and key-file credential changes. Emulator only: the rekey flow sets the app's
 * selected vault preference (restored afterwards) and may share storage with other vaults. Run
 * alone, like the other synthetic classes.
 */
@RunWith(AndroidJUnit4::class)
class CredentialEntryTest {
    companion object {
        @org.junit.ClassRule @JvmField val vault = SyntheticVaultRule("credential-entry")
        const val PASSWORD = "Synthetic-Credential-Entry-9274!"
        const val SECRET = "Synthetic-Undo-Secret-5813"
    }

    /**
     * Types [SECRET] into [field] and wipes it as the app does, then reports whether the field's
     * editor state still holds it. TextView saves its undo history with that state (every typed
     * and replaced span), so a field that recorded any keeps the secret there.
     */
    private fun keepsUndoHistory(field: EditText): Boolean {
        field.text.insert(0, SECRET)
        field.text.append('!')
        KeyMaterial.wipe(field.text)
        assertEquals("", field.text.toString())
        val parcel = android.os.Parcel.obtain()
        val saved =
            try {
                parcel.writeParcelable(field.onSaveInstanceState(), 0)
                parcel.marshall()
            } finally {
                parcel.recycle()
            }
        return listOf(Charsets.UTF_16LE, Charsets.UTF_8).any { charset ->
            val needle = SECRET.toByteArray(charset)
            (0..saved.size - needle.size).any { at ->
                needle.indices.all { saved[at + it] == needle[it] }
            }
        }
    }

    /** Whether the undo command takes back typing in [field]. */
    private fun undoes(field: EditText): Boolean {
        field.text.insert(0, SECRET)
        field.onTextContextMenuItem(android.R.id.undo)
        return field.text.toString() != SECRET
    }

    @Test
    fun secretFieldsKeepNoUndoHistory() {
        val context = ContextThemeWrapper(vault.context, R.style.PasswordManagerTheme)
        vault.instrumentation.runOnMainSync {
            val parent = LinearLayout(context)
            fun secretFields() =
                listOf(
                    MobileUi.field(context, parent, "Master password", "", secret = true),
                    MobileUi.secretInput(context, material = false),
                )
            // The probes work: ordinary fields record the edits and undo them.
            for (ordinary in
                listOf(
                    EditText(context),
                    MobileUi.field(context, parent, "Name", "", secret = false),
                )) {
                assertTrue("Ordinary field must record undo", keepsUndoHistory(ordinary))
            }
            assertTrue(undoes(MobileUi.field(context, parent, "Name", "", secret = false)))
            for (field in secretFields()) {
                assertFalse("Secret field recorded undo history", keepsUndoHistory(field))
                assertEquals(
                    android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING,
                    field.imeOptions and
                        android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING,
                )
                assertEquals(
                    android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    field.inputType and android.text.InputType.TYPE_MASK_VARIATION,
                )
            }
            for (field in secretFields()) assertFalse("Secret field undid typing", undoes(field))
        }
    }

    @Test
    fun changingToAKeyFileKeepsTheChosenKeyAcrossReauthentication() {
        vault.requireUnlocked()
        val instrumentation = vault.instrumentation
        val context = vault.context
        val settings = context.getSharedPreferences("settings", android.content.Context.MODE_PRIVATE)
        val savedVault = settings.getString("vault", null)
        val savedPrompt = settings.getString("rekey_recovery_prompt", null)
        val name = SyntheticKeys.create(PASSWORD).getString("vault")
        // Other vaults may share the storage: the unlock form must offer this one.
        settings.edit().putString("vault", name).commit()
        val key = ByteArray(32) { (it * 7 + 3).toByte() }
        context.cacheDir.resolve("parity-document-fixture").writeBytes(key)
        val uri = Uri.parse("content://dev.nelszack.passwordmanager.paritydocuments/fixture")
        val filter =
            IntentFilter(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                addDataType("*/*")
            }
        val monitor =
            instrumentation.addMonitor(
                filter,
                Instrumentation.ActivityResult(Activity.RESULT_OK, Intent().setData(uri)),
                true,
            )
        val scenario = vault.launch(MobileManagementFixtureActivity::class.java)
        val screen = SyntheticScreen(scenario, vault)
        try {
            screen.clickRow("Vault credentials")
            screen.click("Change to an external key file")
            // First reauthentication, before choosing the key.
            screen.waitFor("Unlock vault")
            screen.input("Master password", PASSWORD)
            screen.click("Unlock with password")
            screen.click("Choose replacement key file")
            // The key is chosen; the second reauthentication must not lose it.
            screen.waitFor("Use your original password or key file for this operation.")
            screen.input("Master password", PASSWORD)
            screen.click("Unlock with password")
            assertEquals(1, monitor.hits)
            // The rekey runs in the background and locks; then only the key file opens the vault.
            val deadline = android.os.SystemClock.elapsedRealtime() + 20000
            var unlocked = false
            while (!unlocked && android.os.SystemClock.elapsedRealtime() < deadline) {
                vault.drain()
                unlocked =
                    runCatching {
                            Vault.requestWithKey(
                                "unlock",
                                key.copyOf(),
                                "vault" to name,
                                "credential" to "key_file",
                            )
                        }
                        .isSuccess
                if (!unlocked) Thread.sleep(200)
            }
            assertTrue("The replacement key file opens the vault after the rekey", unlocked)
            assertThrows(VaultException::class.java) { SyntheticKeys.unlock(name, PASSWORD) }
        } finally {
            instrumentation.removeMonitor(monitor)
            context.contentResolver.delete(uri, null, null)
            scenario.close()
            vault.drain()
            // Remove the synthetic vault and its recovery copy with whichever credential opens it.
            val opened =
                runCatching {
                        Vault.requestWithKey(
                            "unlock",
                            key.copyOf(),
                            "vault" to name,
                            "credential" to "key_file",
                        )
                    }
                    .isSuccess || runCatching { SyntheticKeys.unlock(name, PASSWORD) }.isSuccess
            if (opened) {
                runCatching { Vault.request("delete_rekey_recovery", "confirmed" to true) }
                runCatching { Vault.request("delete_vault", "confirmed" to true) }
            }
            key.fill(0)
            settings
                .edit()
                .apply {
                    if (savedVault == null) remove("vault") else putString("vault", savedVault)
                    if (savedPrompt == null) remove("rekey_recovery_prompt")
                    else putString("rekey_recovery_prompt", savedPrompt)
                }
                .commit()
        }
    }
}
