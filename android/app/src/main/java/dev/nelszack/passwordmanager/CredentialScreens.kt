package dev.nelszack.passwordmanager

/** Vault credential changes and local vault deletion, shown inside a [ManagementActivity]. */
internal class CredentialScreens(private val host: ManagementActivity) {
    fun show() {
        with(host) {
            page("Vault credentials")
            label(
                "Change what opens this vault, or delete it. You unlock with your current password or key file first. Create a backup before you start.\n\nOther devices keep syncing after a change. A key file is never synced: copy the new one to them yourself, and keep the old one until they have all synced. This phone also keeps a recovery copy that the old password or key file still opens, and offers to delete it once the new one works. Set up biometric unlock again afterward."
            )
            button("Change master password") { unlockOriginal { rekeyForm() } }
            button("Change to an external key file") {
                unlockOriginal {
                    page("Choose replacement key")
                    label(
                        "Choose a key file you have already saved. To make a new one, lock the app, then open Add or restore a vault → Use a key file instead of a password → Generate and save a new key file."
                    )
                    button("Choose replacement key file") {
                        pickFile { bytes ->
                            // Reauthenticate after returning from the key picker; the unlock
                            // owns the chosen key until the rekey takes it.
                            unlockWithKey(bytes, fresh = true, originalOnly = true) { key ->
                                rekey("key_file", key)
                            }
                        }
                    }
                    button("Cancel") { showHome() }
                }
            }
            button("Replace encryption key") { unlock({ rotateForm() }) }
            button("Delete recovery copies") {
                unlockOriginal {
                    show()
                    task({ Vault.json("rekey_recovery").getInt("copies") }) { copies ->
                        if (copies == 0)
                            notice("This vault has no recovery copies on this phone.")
                        else confirmCleanup(copies)
                    }
                }
            }
            button("Delete this vault from this phone") {
                unlockOriginal {
                    confirm(
                        "Permanently delete the selected local vault? This does not delete cloud or exported copies. Make sure you have a tested backup."
                    ) {
                        val name = selectedVault
                        sessionChangingTask({
                            check(Vault.primaryUnlock) { "Original password/key unlock required" }
                            Vault.request("delete_vault", "confirmed" to true)
                        }) {
                            DeviceKeys.disable(this, name)
                            selectedVault = ""
                            Vault.lock()
                            showHome()
                        }
                    }
                }
            }
            button("Back to tools") { tools() }
        }
    }

    /**
     * Replaces the vault's data key and rewrites the vault under it. The password or key file
     * stays the same and is entered again here, so a biometric session is enough to start.
     */
    private fun rotateForm() {
        with(host) {
            page("Replace encryption key")
            pageBack = { show() }
            label(
                "Your password or key file stays the same: this replaces the hidden key that encrypts your items. Use it if someone may have copied this vault while it was unlocked, because changing the password or key file alone does not lock out a copied hidden key."
            )
            notice(
                "Sync your other devices first: they must download the vault again, and changes only they have cannot be merged afterwards. They open it with the same password or key file. Backups and older server copies keep the old hidden key. Biometric unlock must be set up again afterward."
            )
            val question =
                "Replace this vault's hidden encryption key? Your password or key file stays the same. Other devices must download the vault again, so sync them first. This cannot be undone."
            val password = edit("Current master password", secret = true)
            button("Replace key using password") {
                check(password.text.isNotEmpty()) { "Enter the current master password" }
                confirm(question, "Replace key") { rotate("password", KeyMaterial.take(password)) }
            }
            button("Replace key using key file") {
                confirm(question, "Choose key file") {
                    pickFile { bytes ->
                        // The picker may outlast the leave-lock delay; unlock again if it did.
                        unlockWithKey(bytes) { key -> rotate("key_file", key) }
                    }
                }
            }
            button("Cancel") { show() }
        }
    }

    /** Rotates with [key], the vault's current password bytes or key file; wipes it. */
    private fun rotate(credential: String, key: ByteArray) {
        with(host) {
            val vault = selectedVault
            val context = applicationContext
            keyTask(key, {
                Vault.requestWithKey(
                    "rotate_data_key",
                    it,
                    "credential" to credential,
                    "confirmed" to true,
                )
                // The biometric enrollment holds the key that was just replaced.
                val enrolled = DeviceKeys.enabled(context, vault)
                DeviceKeys.disable(context, vault)
                afterToolChange() to enrolled
            }) { (saved, enrolled) ->
                show()
                notice(
                    "Encryption key replaced. $saved" +
                        if (enrolled) "\nSet up biometric unlock again in Settings." else ""
                )
            }
        }
    }

    private fun rekeyForm() {
        with(host) {
            page("Change master password")
            pageBack = { show() }
            val password = edit("New master password", secret = true)
            val confirmation = edit("Confirm new password", secret = true)
            button("Change password") {
                check(password.text.contentEquals(confirmation.text)) { "Passwords do not match" }
                confirm(
                    "Re-encrypt this vault with the new password and disable its biometric enrollment?"
                ) {
                    KeyMaterial.wipe(confirmation.text)
                    rekey("password", KeyMaterial.take(password))
                }
            }
            button("Cancel") { showHome() }
        }
    }

    /** Re-encrypts with [key], a new password's UTF-8 bytes or a key file; wipes it. */
    private fun rekey(credential: String, key: ByteArray) {
        with(host) {
            if (!Vault.primaryUnlock) {
                key.fill(0)
                error("Unlock with the original password or key file first")
            }
            val vault = selectedVault
            val context = applicationContext
            // Rekeying locks the vault; the result still lands after the screen clears for it.
            // A credential change retires the biometric enrollment (which holds the data key a
            // rewrap keeps) once the rekey succeeds, before anything else can fail; a failed
            // rekey keeps it.
            keyTask(key, {
                Vault.requestWithKey("rekey", it, "credential" to credential)
                DeviceKeys.disable(context, vault)
            }, changesSession = true) {
                // Offer to delete the old-credential copy once the new credentials unlock it.
                settings.edit().putString(RECOVERY_PROMPT, vault).apply()
                Vault.lock()
                showHome()
            }
        }
    }

    /**
     * Once per credential change, after the new credentials have unlocked the vault, offers to
     * delete the recovery copy that the old credentials still open.
     */
    fun offerRecoveryCleanup() {
        with(host) {
            val vault = selectedVault
            if (settings.getString(RECOVERY_PROMPT, null) != vault || !Vault.primaryUnlock) return
            settings.edit().remove(RECOVERY_PROMPT).apply()
            task({ Vault.json("rekey_recovery").getInt("copies") }) { copies ->
                if (copies > 0 && selectedVault == vault) confirmCleanup(copies)
            }
        }
    }

    private fun confirmCleanup(copies: Int) {
        with(host) {
            confirm(
                (if (copies == 1) "Delete this vault's recovery copy?"
                else "Delete this vault's $copies recovery copies?") +
                    "\n\nEach copy is a complete vault: the one saved before a password or key " +
                    "file change, or the version kept when sync replaced this vault or settled a " +
                    "conflict. It still opens with the password or key file it was saved under, " +
                    "which may be an OLD one: anyone who has, or later learns, it can open the " +
                    "copy. Delete them once you are sure the current credentials work.\n\n" +
                    "If this vault syncs, the server also keeps up to two earlier versions; " +
                    "versions uploaded before the change stay encrypted with the old " +
                    "credentials until newer uploads replace them."
            ) {
                task({ Vault.json("delete_rekey_recovery", "confirmed" to true).getInt("deleted") }) {
                    deleted ->
                    notice(
                        if (deleted == 1) "Deleted the recovery copy."
                        else "Deleted $deleted recovery copies."
                    )
                }
            }
        }
    }

    private companion object {
        /** Preference naming the vault whose next primary unlock offers cleanup. */
        const val RECOVERY_PROMPT = "rekey_recovery_prompt"
    }
}
