package dev.nelszack.passwordmanager

/**
 * The credential notice replies carry (Rust's `credential_notice`): which password or key file
 * opens this vault now, after a concurrent change on another device was settled, and which
 * recovery copy the other one still opens. Rust sends it with the first `sync` or `cloud_resolve`
 * reply after the change, success or error, and only once; it is kept here until a screen shows
 * it ([take]), so a background sync or an error reply cannot lose it.
 */
class CredentialNotices {
    private var pending: String? = null

    /**
     * Keeps [value] (a reply's `notice` field, as `JSONObject.opt` returns it) when it is real
     * text. JSON null (`JSONObject.NULL`, which `optString` would turn into "null"), a missing
     * field and blank text leave a pending notice in place; a different notice is added to it.
     */
    @Synchronized
    fun note(value: Any?) {
        val notice = (value as? String)?.takeIf { it.isNotBlank() } ?: return
        val current = pending
        pending =
            when {
                current == null -> notice
                current.contains(notice) -> current
                else -> "$current\n\n$notice"
            }
    }

    /** The pending notice, once. */
    @Synchronized fun take(): String? = pending.also { pending = null }
}
