package dev.nelszack.passwordmanager

/** Settings → Allowed apps: the per-app allow list for autofill and passkeys. */
internal class AppAccessScreens(private val host: ManagementActivity) {
    fun show(back: () -> Unit, message: String = "") {
        with(host) {
            task({ AppAccess.list(applicationContext) }) { apps ->
                page("Allowed apps")
                pageBack = back
                // Apps that asked while the person was away appear on return, or on Refresh.
                reloadOnResume = { show(back) }
                barAction(R.drawable.pm_icon_sync, "Refresh") { show(back) }
                label(
                    "Only the apps you allow here can use autofill, save logins, or ask for passwords and passkeys. Any other app gets nothing from Password Manager."
                )
                if (message.isNotEmpty()) notice(message)
                val allowed = apps.filter { it.allowed }
                val waiting = apps.filterNot { it.allowed }
                if (apps.isEmpty())
                    notice(
                        "No apps have asked yet. Open the sign-in screen of an app or browser, then come back here to allow it."
                    )
                if (allowed.isNotEmpty()) {
                    section("Allowed")
                    allowed.forEach { row(it, back) }
                }
                if (waiting.isNotEmpty()) {
                    section("Asked, not allowed")
                    waiting.forEach { row(it, back) }
                }
                label(
                    "An app appears here the first time it asks. An allowed app can fill the logins saved for it, and the logins for any website it shows, such as a sign-in page inside the app. The app can read what is filled, so only allow apps you trust.",
                    13f,
                )
            }
        }
    }

    private fun row(app: AppAccessEntry, back: () -> Unit) {
        val status =
            when (app.status) {
                AppAccessEntry.Status.ALLOWED -> "Allowed"
                AppAccessEntry.Status.NOT_ALLOWED -> "Not allowed"
                AppAccessEntry.Status.RESIGNED -> "Signing key changed · not allowed"
            }
        val badge = app.label.firstOrNull(Char::isLetterOrDigit)?.uppercaseChar()?.toString() ?: "A"
        host.actionRow(app.label, "$status · ${app.packageName}", badge) { choose(app, back) }
    }

    private fun choose(app: AppAccessEntry, back: () -> Unit) {
        with(host) {
            val message =
                when (app.status) {
                    AppAccessEntry.Status.ALLOWED ->
                        "${app.label} can use autofill and passkeys.\n\n${app.packageName}"
                    AppAccessEntry.Status.NOT_ALLOWED ->
                        "Allow ${app.label} to use autofill and passkeys? It will be able to fill and read your logins for any website it shows. Only allow apps you trust.\n\n${app.packageName}"
                    AppAccessEntry.Status.RESIGNED ->
                        "${app.label} was allowed, but it is now signed with a different key. This happens when an app is reinstalled from another source. Allow it again only if you installed it yourself.\n\n${app.packageName}"
                }
            val dialog =
                com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                    .setTitle(app.label)
                    .setMessage(message)
                    .setNegativeButton("Cancel", null)
                    .setNeutralButton("Remove from list") { _, _ ->
                        task({ AppAccess.forget(applicationContext, app.packageName) }) { show(back) }
                    }
                    .setPositiveButton(if (app.allowed) "Don't allow" else "Allow") { _, _ ->
                        task({ AppAccess.setAllowed(applicationContext, app, !app.allowed) }) { applied ->
                            show(
                                back,
                                if (applied) ""
                                else
                                    "${app.label} asked again or changed since you opened it. Check it below and try again.",
                            )
                        }
                    }
                    .create()
            track(dialog)
            dialog.show()
        }
    }
}
