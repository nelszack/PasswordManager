package dev.nelszack.passwordmanager

import android.content.Context

/**
 * One app that has asked to use the vault, as this device remembers it. An approval belongs to
 * the signing certificates seen when the app asked: a reinstall signed by anyone else starts over
 * as [Status.RESIGNED] and needs approving again.
 */
internal data class AppAccessEntry(
    val packageName: String,
    val status: Status,
    val signer: String,
    val lastSeen: Long,
    val label: String,
) {
    enum class Status(val code: Char) {
        ALLOWED('a'),
        NOT_ALLOWED('n'),
        /** Was allowed, then asked again signed by a different certificate. */
        RESIGNED('r'),
    }

    val allowed
        get() = status == Status.ALLOWED

    fun encode() = "${status.code}|$signer|$lastSeen|$label"

    companion object {
        private const val MAX_LABEL = 100

        fun decode(packageName: String, value: String?): AppAccessEntry? {
            val parts = value?.split('|', limit = 4)?.takeIf { it.size == 4 } ?: return null
            val status = Status.entries.firstOrNull { it.code.toString() == parts[0] } ?: return null
            val seen = parts[2].toLongOrNull() ?: return null
            if (parts[1].isEmpty()) return null
            return AppAccessEntry(packageName, status, parts[1], seen, parts[3])
        }

        /** A label safe to show and store: one line, bounded, never empty. */
        fun cleanLabel(label: CharSequence?, packageName: String): String =
            label
                ?.toString()
                ?.filterNot(Char::isISOControl)
                ?.trim()
                ?.take(MAX_LABEL)
                ?.ifEmpty { null } ?: packageName

        /**
         * What [existing] becomes when [packageName], signed by [signer], asks at [now]. Only an
         * app already approved with the same signer stays allowed, or one whose new key Android
         * shows was [rotated] from the approved one (APK signature v3 key rotation); anything new
         * is recorded as not allowed so it can be approved in settings.
         */
        fun visit(
            existing: AppAccessEntry?,
            packageName: String,
            signer: String,
            label: String,
            now: Long,
            rotated: Boolean = false,
        ): AppAccessEntry =
            when {
                existing == null -> AppAccessEntry(packageName, Status.NOT_ALLOWED, signer, now, label)
                existing.signer != signer && rotated ->
                    existing.copy(signer = signer, lastSeen = now, label = label)
                existing.signer != signer ->
                    AppAccessEntry(
                        packageName,
                        if (existing.status == Status.NOT_ALLOWED) Status.NOT_ALLOWED
                        else Status.RESIGNED,
                        signer,
                        now,
                        label,
                    )
                else -> existing.copy(lastSeen = now, label = label)
            }

        /** Whether [visited] differs from [existing] enough to write it back. */
        fun worthSaving(existing: AppAccessEntry?, visited: AppAccessEntry, refreshMs: Long) =
            existing == null ||
                existing.copy(lastSeen = visited.lastSeen) != visited ||
                visited.lastSeen - existing.lastSeen >= refreshMs

        /**
         * The packages to forget so at most [max] apps are remembered: the oldest that are not
         * allowed, never [keep] (the app asking now) and never an allowed app. Past the limit with
         * nothing to drop, the list grows rather than lose the request.
         */
        fun overflow(entries: Collection<AppAccessEntry>, max: Int, keep: String): List<String> =
            entries
                .filterNot { it.allowed || it.packageName == keep }
                .sortedBy(AppAccessEntry::lastSeen)
                .take((entries.size - max).coerceAtLeast(0))
                .map(AppAccessEntry::packageName)
    }
}

/**
 * The device-only allow list for autofill and the credential provider. Only apps the person has
 * allowed get suggestions, save prompts, passwords or passkeys; every other app that asks is
 * remembered (name and signer only) so it can be allowed in Settings → Allowed apps. The list is
 * never synced: package names are Android-specific and would reveal which apps are installed.
 */
internal object AppAccess {
    private const val PREFS = "app-access"
    private const val PREFIX = "app:"
    private const val MAX_APPS = 200
    private const val REFRESH_MS = 60 * 60 * 1000L

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun all(context: Context): List<AppAccessEntry> =
        prefs(context).all.mapNotNull { (key, value) ->
            if (!key.startsWith(PREFIX)) null
            else AppAccessEntry.decode(key.removePrefix(PREFIX), value as? String)
        }

    private fun entry(context: Context, packageName: String) =
        AppAccessEntry.decode(packageName, prefs(context).getString(PREFIX + packageName, null))

    /**
     * Whether [packageName] may use the vault. Records the request when the app is new, unknown or
     * re-signed. An app whose signer cannot be read is refused and not recorded.
     */
    fun allows(context: Context, packageName: String): Boolean {
        if (packageName == context.packageName) return true
        val signer =
            runCatching { CallerIdentity.signerKey(context, packageName) }.getOrNull()
                ?: return false
        val label =
            AppAccessEntry.cleanLabel(
                runCatching {
                        val manager = context.packageManager
                        manager.getApplicationLabel(manager.getApplicationInfo(packageName, 0))
                    }
                    .getOrNull(),
                packageName,
            )
        synchronized(this) {
            val existing = entry(context, packageName)
            val rotated =
                existing != null &&
                    existing.allowed &&
                    existing.signer != signer &&
                    CallerIdentity.signedInLineage(context, packageName, existing.signer)
            val visited =
                AppAccessEntry.visit(
                    existing,
                    packageName,
                    signer,
                    label,
                    System.currentTimeMillis(),
                    rotated,
                )
            if (AppAccessEntry.worthSaving(existing, visited, REFRESH_MS)) {
                val editor = prefs(context).edit().putString(PREFIX + packageName, visited.encode())
                if (existing == null)
                    AppAccessEntry.overflow(all(context) + visited, MAX_APPS, packageName).forEach {
                        editor.remove(PREFIX + it)
                    }
                editor.apply()
            }
            return visited.allowed
        }
    }

    /** Every remembered app: allowed first, then the most recent requests. */
    fun list(context: Context): List<AppAccessEntry> =
        synchronized(this) { all(context) }
            .sortedWith(
                compareByDescending<AppAccessEntry> { it.allowed }
                    .thenByDescending(AppAccessEntry::lastSeen)
            )

    fun count(context: Context): Int = synchronized(this) { all(context).count { it.allowed } }

    /**
     * Allows or refuses the app [shown] describes. Returns false, changing nothing, if the app has
     * since asked with another signer or changed status: the person must see it again first.
     */
    fun setAllowed(context: Context, shown: AppAccessEntry, allowed: Boolean): Boolean {
        synchronized(this) {
            val existing = entry(context, shown.packageName)
            if (existing == null || existing.signer != shown.signer || existing.status != shown.status)
                return false
            val status =
                if (allowed) AppAccessEntry.Status.ALLOWED else AppAccessEntry.Status.NOT_ALLOWED
            prefs(context)
                .edit()
                .putString(PREFIX + shown.packageName, existing.copy(status = status).encode())
                .apply()
            return true
        }
    }

    fun forget(context: Context, packageName: String) {
        synchronized(this) { prefs(context).edit().remove(PREFIX + packageName).apply() }
    }
}
