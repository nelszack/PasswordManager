package dev.nelszack.passwordmanager

import android.view.ViewGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONObject

/** Metadata only; Rust's login_save_review request compares the password. */
internal data class SavedLoginCandidate(
    val id: Long,
    val name: String,
    /** The login's saved username, which an update keeps. */
    val username: String,
    val origin: String?,
)

internal data class LoginSavePlan(
    val alreadySaved: SavedLoginCandidate?,
    val updatable: List<SavedLoginCandidate>,
    /** The login to offer first when the new password most likely belongs to it. */
    val preferred: SavedLoginCandidate?,
)

/**
 * Turns Rust's add-or-update decision (`login_save_review`, shared with the browser extension)
 * into the choices Autofill and Credential Manager saves show. Rust matches usernames, ignoring
 * case and surrounding whitespace as sites commonly do for emails.
 */
internal object LoginSavePolicy {
    fun plan(
        username: String,
        alreadySaved: SavedLoginCandidate?,
        candidates: List<SavedLoginCandidate>,
        usernameMatches: Set<Long>,
        target: SavedLoginCandidate?,
        preferUpdate: Boolean,
    ): LoginSavePlan {
        if (alreadySaved != null) return LoginSavePlan(alreadySaved, emptyList(), null)
        // Change-password forms often omit the username: then every saved login may be the one.
        val updatable =
            if (username.isBlank()) candidates else candidates.filter { it.id in usernameMatches }
        return LoginSavePlan(null, updatable, target?.takeIf { preferUpdate && it in updatable })
    }

    /** An update keeps the login's saved username rather than renaming it to the captured one. */
    fun updateUsername(candidate: SavedLoginCandidate): String? = candidate.username.ifEmpty { null }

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
    private fun candidate(entry: JSONObject) =
        SavedLoginCandidate(
            entry.getLong("id"),
            entry.getString("name"),
            entry.opt("username") as? String ?: "",
            entry.opt("origin") as? String,
        )

    private fun plan(username: String, review: JSONObject): LoginSavePlan {
        val candidates = review.getJSONArray("candidates")
        val matches = review.getJSONArray("usernameMatches")
        return LoginSavePolicy.plan(
            username,
            review.optJSONObject("alreadySaved")?.let(::candidate),
            (0 until candidates.length()).map { candidate(candidates.getJSONObject(it)) },
            (0 until matches.length()).map(matches::getLong).toSet(),
            review.optJSONObject("target")?.let(::candidate),
            review.optBoolean("preferUpdate"),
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
            // One request, so the duplicate check and the candidates share a snapshot.
            val review =
                Vault.request(
                    "login_save_review",
                    "origin" to origin,
                    "hostname_only" to hostnameOnly,
                    "username" to username,
                    "password" to password,
                ) as JSONObject
            plan(username, review)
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
                                // Preserve the Autofill command's default expected revision and
                                // confirmation arguments.
                                VaultCommands.update(
                                    candidate.id,
                                    title,
                                    LoginSavePolicy.updateUsername(candidate),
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
                            .setMessage(
                                "Replace the password for ${candidate.name} at $previousOrigin?" +
                                    if (username.isNotBlank() && username.trim() != candidate.username)
                                        "\nIts saved username “${candidate.username}” stays as it is."
                                    else ""
                            )
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Update") { _, _ -> guarded { save(candidate) } }
                            .show()
                    }
                }
                val preferred = plan.preferred
                if (preferred != null) {
                    label("Update the saved password for “${preferred.name}”, or save a new login.")
                    updateButton(preferred, primary = true)
                }
                controls += button("Save new login") { save() }
                plan.updatable.filter { it != preferred }.forEach { updateButton(it, primary = false) }
                controls += button("Cancel") { finish() }
            }
        }
    }
}
