package dev.nelszack.passwordmanager

import org.json.JSONObject

/** UI access to the shared profiles after a worker has loaded Vault's cached response. */
internal object MobileItemProfiles {
    @Volatile private var profiles: Map<String, JSONObject> = emptyMap()

    /** Call inside task, before rendering any kinds or their titles. */
    fun load(): Map<String, JSONObject> =
        Vault.itemProfiles().also {
            check(it.isNotEmpty()) { "No item types are available" }
            profiles = it
        }

    /** Read-only access for list adapters and menus; never makes a native request. */
    fun get(kind: String): JSONObject? = profiles[kind]

    fun title(kind: String): String = get(kind)?.optString("title")?.takeIf(String::isNotBlank) ?: kind
}
