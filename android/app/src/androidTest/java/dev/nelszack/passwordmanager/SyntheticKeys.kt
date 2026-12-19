package dev.nelszack.passwordmanager

import org.json.JSONObject

/**
 * Shorthand for requests that take key material, which crosses JNI only as raw bytes (see
 * [Vault.requestWithKey]). Synthetic passwords only.
 */
object SyntheticKeys {
    fun create(password: String) =
        Vault.requestWithKey("create", password.toByteArray()) as JSONObject

    fun unlock(vault: String, password: String) =
        Vault.requestWithKey(
            "unlock",
            password.toByteArray(),
            "vault" to vault,
            "credential" to "password",
        )
}
