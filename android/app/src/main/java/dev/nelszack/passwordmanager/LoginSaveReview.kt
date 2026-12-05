package dev.nelszack.passwordmanager

import android.view.ViewGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONArray

/** Metadata only; password comparison stays in Rust's saved_logins request. */
internal data class SavedLoginCandidate(
    val id: Long,
    val name: String,
    val username: String,
    val origin: String?,
)

internal data class LoginSavePlan(
    val alreadySaved: SavedLoginCandidate?,
    val updatable: List<SavedLoginCandidate>,
    val preferUpdate: Boolean,
)

/** The same account-selection policy for Autofill and Credential Manager saves. */
internal object LoginSavePolicy {
    fun review(
        username: String,
        entries: List<SavedLoginCandidate>,
        saved: List<SavedLoginCandidate>,
    ): LoginSavePlan {
        if (saved.isNotEmpty()) return LoginSavePlan(saved.first(), emptyList(), false)
        // Change-password forms often omit the username. Otherwise, sites commonly treat email
        // usernames as case-insensitive and ignore surrounding whitespace.
        val captured = username.trim()
        return LoginSavePlan(
            null,
            entries.filter {
                captured.isEmpty() || it.username.trim().equals(captured, ignoreCase = true)
            },
            captured.isEmpty() && entries.size == 1,
        )
    }

    fun checkUpdateOrigin(previousOrigin: String?, savedOrigin: String) {
        check(previousOrigin == null || previousOrigin == savedOrigin) {
            "Set the saved website address to match this login before updating it"
        }
    }
}

/** Shared save review, including duplicate detection and explicitly confirmed password updates. */
internal class LoginSaveReview(
    private val host: VaultActivity,
    private val container: ViewGroup,
    private val guarded: (() -> Unit) -> Unit,
) {
    private fun candidates(entries: JSONArray): List<SavedLoginCandidate> =
        (0 until entries.length()).map { index ->
            val entry = entries.getJSONObject(index)
            SavedLoginCandidate(
                entry.getLong("id"),
                entry.getString("name"),
                entry.opt("username") as? String ?: "",
                entry.opt("origin") as? String,
            )
        }

    private fun reviewButton(title: String, primary: Boolean, action: () -> Unit) =
        MobileUi.button(host, title, primary = primary) { guarded(action) }.also(container::addView)

    fun show(
        origin: String,
        username: String,
        password: String,
        hostnameOnly: Boolean = false,
        done: () -> Unit,
    ) {
        host.task({
            val entries =
                Vault.request(if (hostnameOnly) "hostname_logins" else "logins", "origin" to origin)
                    as JSONArray
            val saved =
                Vault.request(
                    "saved_logins",
                    "origin" to origin,
                    "hostname_only" to hostnameOnly,
                    "username" to username,
                    "password" to password,
                ) as JSONArray
            LoginSavePolicy.review(username, candidates(entries), candidates(saved))
        }) { plan ->
            with(host) {
                val existing = plan.alreadySaved
                if (existing != null) {
                    page("Login already saved")
                    label(
                        "“${existing.name}” already has this username and password. Nothing was changed."
                    )
                    reviewButton("Done", primary = true, action = done)
                    return@task
                }
                page("Save login")
                label("Website or app: $origin\nUsername: ${username.ifBlank { "(not captured)" }}")
                val address =
                    if (hostnameOnly) {
                        label(
                            "Chrome supplied the hostname but not the port. Check the saved website address and include a nonstandard port if needed."
                        )
                        edit("Saved website address", origin)
                    } else null
                val suggested =
                    runCatching { java.net.URI(origin).host?.removePrefix("www.") }.getOrNull()
                        ?: origin
                val name = edit("Login name", suggested)
                // One save at a time: every choice is disabled while a save runs.
                val submission = Submission()
                val controls = mutableListOf<android.view.View>()
                fun save(candidate: SavedLoginCandidate? = null) {
                    val savedOrigin =
                        address?.let {
                            CallerIdentity.addressBarOrigin(it.text.toString().trim(), origin)
                        } ?: origin
                    val previousOrigin =
                        candidate?.let { if (hostnameOnly) requireNotNull(it.origin) else origin }
                    LoginSavePolicy.checkUpdateOrigin(previousOrigin, savedOrigin)
                    val title = candidate?.name ?: name.text.toString()
                    submit(submission, controls, {
                        Vault.command(
                            if (candidate == null)
                                VaultCommands.add(title, username, password, listOf(savedOrigin))
                            else
                                // No captured username keeps the saved one. Preserve the Autofill
                                // command's default expected revision and confirmation arguments.
                                VaultCommands.update(
                                    candidate.id,
                                    title,
                                    username.ifBlank { null },
                                    password,
                                    listOf(savedOrigin),
                                )
                        )
                        // Return to the calling app without waiting for sync.
                        Vault.queueSync()
                    }) { done() }
                }
                fun updateButton(candidate: SavedLoginCandidate, primary: Boolean) {
                    val previousOrigin = if (hostnameOnly) requireNotNull(candidate.origin) else origin
                    val account = candidate.username.takeIf { username.isBlank() && it.isNotBlank() }
                    val title =
                        "Update ${candidate.name}" +
                            (account?.let { " ($it)" } ?: "") +
                            "\n$previousOrigin"
                    controls += reviewButton(title, primary) {
                        MaterialAlertDialogBuilder(host)
                            .setMessage("Replace the password for ${candidate.name} at $previousOrigin?")
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Update") { _, _ -> guarded { save(candidate) } }
                            .show()
                    }
                }
                if (plan.preferUpdate) {
                    label(
                        "Update the saved password for “${plan.updatable[0].name}”, or save a new login."
                    )
                    updateButton(plan.updatable[0], primary = true)
                    controls += button("Save new login") { save() }
                } else {
                    controls += button("Save new login") { save() }
                    plan.updatable.forEach { updateButton(it, primary = false) }
                }
                controls += button("Cancel") { finish() }
            }
        }
    }
}
