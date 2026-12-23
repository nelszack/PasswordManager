package dev.nelszack.passwordmanager

/**
 * The credential notice replies carry: which recovery copies of this vault open with a password or
 * key file it no longer uses. Rust computes it from the copies on every sync and sync-status
 * reply, success or error, until the person dismisses it (`dismiss_credential_notice`) or deletes
 * the copies; each reply carries the whole notice, so a newer one replaces a pending one. It is
 * kept here until a screen shows it ([take]). While shown, and once dismissed in this process,
 * the same notice from replies still in flight is ignored; a failed dismissal ([undismiss]) lets
 * it come back.
 */
class CredentialNotices {
    private var pending: String? = null
    private var showing: String? = null
    private val dismissed = mutableSetOf<String>()

    /**
     * Keeps [value] (a reply's `notice` field, as `JSONObject.opt` returns it) when it is real
     * text. JSON null (`JSONObject.NULL`, which `optString` would turn into "null"), a missing
     * field and blank text leave a pending notice in place.
     */
    @Synchronized
    fun note(value: Any?) {
        val notice = (value as? String)?.takeIf { it.isNotBlank() } ?: return
        if (notice != showing && notice !in dismissed) pending = notice
    }

    /** The pending notice, once; it counts as showing until [closed]. */
    @Synchronized fun take(): String? = pending?.also {
        showing = it
        pending = null
    }

    /**
     * The dialog showing [notice] closed: dismissed by the person ([dismiss]), or not, in which case
     * a later reply shows it again.
     */
    @Synchronized
    fun closed(notice: String, dismiss: Boolean) {
        if (showing == notice) showing = null
        if (dismiss) dismissed += notice
    }

    /** Rust could not record the dismissal: a later reply shows [notice] again. */
    @Synchronized fun undismiss(notice: String) {
        dismissed -= notice
    }
}
