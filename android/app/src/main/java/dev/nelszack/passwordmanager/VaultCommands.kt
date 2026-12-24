package dev.nelszack.passwordmanager

import org.json.JSONArray
import org.json.JSONObject

/**
 * Typed vault commands shared with the desktop service (`ServerCommand` in pm-contracts). The
 * native bridge runs them through the same Rust code as the desktop, so field names here follow
 * that contract exactly.
 */
object VaultCommands {
    /** A new or edited custom field. */
    data class Field(val name: String, val value: String, val secret: Boolean) {
        fun json(): JSONObject =
            JSONObject().put("name", name).put("value", value).put("secret", secret)
    }

    private fun command(operation: String, arguments: Any? = null): JSONObject =
        JSONObject().put("operation", operation).apply {
            if (arguments != null) put("arguments", arguments)
        }

    private fun target(id: Long) = JSONObject().put("Id", id)

    private fun nullable(value: Any?): Any = value ?: JSONObject.NULL

    /** One item's details; [reveal] also returns the primary secret and secret field values. */
    fun item(id: Long, reveal: Boolean = true) =
        command("management_item", JSONObject().put("id", id).put("reveal", reveal))

    fun delete(id: Long) = command("delete", target(id))

    fun history(id: Long) = command("history", target(id))

    fun restorePassword(id: Long, revision: Int) =
        command(
            "restore_password",
            JSONObject().put("target", target(id)).put("revision", revision),
        )

    fun trash() = command("trash")

    fun restoreTrash(id: Long) = command("restore_trash", id)

    /** Permanently erases one trashed item, or every trashed item when [id] is null. */
    fun purgeTrash(id: Long?) = command("purge_trash", nullable(id))

    /** Reads the current code. Counter-based (HOTP) codes advance their counter. */
    fun authenticatorCode(id: Long) = command("authenticator_data", target(id))

    fun setAuthenticator(id: Long, configuration: String) =
        command(
            "totp",
            JSONObject()
                .put(
                    "Set",
                    JSONObject().put("target", target(id)).put("configuration", configuration),
                ),
        )

    fun removeAuthenticator(id: Long) =
        command("totp", JSONObject().put("Remove", JSONObject().put("target", target(id))))

    fun search(
        query: String? = null,
        name: String? = null,
        username: String? = null,
        url: String? = null,
        notes: String? = null,
        kind: String? = null,
        hasTotp: Boolean? = null,
        weak: Boolean = false,
        staleDays: Long? = null,
        sort: String = "id",
        descending: Boolean = false,
        tags: List<String> = emptyList(),
        favorite: Boolean? = null,
        offset: Int = 0,
        limit: Int? = null,
        includeFacets: Boolean = false,
        cursor: String? = null,
        cacheResults: Boolean = false,
    ) =
        command(
            "list",
            JSONObject()
                .put("query", nullable(query))
                .put("name", nullable(name))
                .put("username", nullable(username))
                .put("url", nullable(url))
                .put("notes", nullable(notes))
                .put(
                    "list",
                    JSONObject()
                        .put("cursor", nullable(cursor))
                        .put("cache_results", cacheResults)
                        .put("offset", offset)
                        .put("limit", nullable(limit))
                        .put("include_facets", includeFacets)
                        .put("kind", nullable(kind))
                        .put("has_totp", nullable(hasTotp))
                        .put("weak", weak)
                        .put("stale_days", nullable(staleDays))
                        .put("sort", sort)
                        .put("descending", descending)
                        .put("tags", JSONArray(tags))
                        .put("favorite", nullable(favorite)),
                ),
        )

    /** One change to every item in [ids], refused if the vault is no longer at [revision]. */
    private fun bulk(ids: List<Long>, revision: Long, action: JSONObject) =
        command(
            "bulk",
            JSONObject()
                .put("ids", JSONArray(ids))
                .put("base_revision", revision)
                .put("action", action),
        )

    fun bulkTags(ids: List<Long>, revision: Long, tags: List<String>) =
        bulk(ids, revision, JSONObject().put("kind", "add_tags").put("tags", JSONArray(tags)))

    fun bulkFavorite(ids: List<Long>, revision: Long, favorite: Boolean) =
        bulk(ids, revision, JSONObject().put("kind", "favorite").put("favorite", favorite))

    fun bulkTrash(ids: List<Long>, revision: Long) =
        bulk(ids, revision, JSONObject().put("kind", "trash"))

    fun refreshList(cursor: String, loaded: Int) =
        command("refresh_list", JSONObject().put("cursor", cursor).put("loaded", loaded))

    fun audit(staleDays: Long?, requireTotp: Boolean, checkBreaches: Boolean) =
        command(
            "audit",
            JSONObject()
                .put("stale_days", nullable(staleDays))
                .put("require_totp", requireTotp)
                .put("check_breaches", checkBreaches),
        )

    /** Adds an item. The first website is primary; the rest are additional. */
    fun add(
        name: String,
        username: String?,
        password: String,
        urls: List<String> = emptyList(),
        notes: String? = null,
        kind: String = "login",
        fields: List<Field> = emptyList(),
        tags: List<String> = emptyList(),
        favorite: Boolean = false,
    ) =
        command(
            "add",
            JSONObject()
                .put(
                    "entry",
                    JSONObject()
                        .put(
                            "entry",
                            JSONObject()
                                .put("name", name)
                                .put("username", nullable(username))
                                .put("password", password)
                                .put("url", nullable(urls.firstOrNull()))
                                .put("notes", nullable(notes))
                                .put("copy", false),
                        )
                        .put("kind", kind)
                        .put("additional_urls", JSONArray(urls.drop(1)))
                        .put("custom_fields", JSONArray(fields.map(Field::json)))
                        .put("tags", JSONArray(tags))
                        .put("favorite", favorite),
                )
                .put("copy_timeout", 0),
        )

    /**
     * Replaces an item's details. With [replaceDetails], websites and custom fields are replaced by
     * [urls] and [fields]; otherwise they are left unchanged. Non-null [tags] replace every tag and
     * non-null [favorite] sets the favorite mark; null leaves each unchanged.
     */
    fun update(
        id: Long,
        name: String,
        username: String?,
        password: String,
        urls: List<String> = emptyList(),
        notes: String? = null,
        kind: String? = null,
        fields: List<Field> = emptyList(),
        replaceDetails: Boolean = false,
        tags: List<String>? = null,
        favorite: Boolean? = null,
    ) =
        command(
            "update",
            JSONObject()
                .put(
                    "entry",
                    JSONObject()
                        .put("target", target(id))
                        .put(
                            "update",
                            JSONObject()
                                .put("name", name)
                                .put("username", nullable(username))
                                .put("url", nullable(urls.firstOrNull()))
                                .put("notes", nullable(notes)),
                        )
                        .put("password", password),
                )
                .put("kind", nullable(kind))
                .put("add_url", JSONArray(urls.drop(1)))
                .put("remove_url", JSONArray())
                .put("clear_urls", replaceDetails)
                .put("set_fields", JSONArray(fields.map(Field::json)))
                .put("remove_fields", JSONArray())
                .put("clear_fields", replaceDetails)
                .put("add_tags", JSONArray(tags.orEmpty()))
                .put("remove_tags", JSONArray())
                .put("clear_tags", tags != null)
                .put("favorite", nullable(favorite)),
        )

    /** Marks or unmarks a favorite, leaving every other detail unchanged. */
    fun setFavorite(id: Long, favorite: Boolean) =
        command(
            "update",
            JSONObject()
                .put("entry", JSONObject().put("target", target(id)).put("update", JSONObject()))
                .put("kind", JSONObject.NULL)
                .put("add_url", JSONArray())
                .put("remove_url", JSONArray())
                .put("clear_urls", false)
                .put("set_fields", JSONArray())
                .put("remove_fields", JSONArray())
                .put("clear_fields", false)
                .put("favorite", favorite),
        )

    /** Adds tags to an item, leaving every other detail (and its existing tags) unchanged. */
    fun addTags(id: Long, tags: List<String>) =
        command(
            "update",
            JSONObject()
                .put("entry", JSONObject().put("target", target(id)).put("update", JSONObject()))
                .put("kind", JSONObject.NULL)
                .put("add_url", JSONArray())
                .put("remove_url", JSONArray())
                .put("clear_urls", false)
                .put("set_fields", JSONArray())
                .put("remove_fields", JSONArray())
                .put("clear_fields", false)
                .put("add_tags", JSONArray(tags))
                .put("remove_tags", JSONArray())
                .put("clear_tags", false),
        )

    /** Deletes an attachment; adding and reading use the bridge's byte requests. */
    fun removeAttachment(id: Long, name: String) =
        command(
            "attachment",
            JSONObject().put("Remove", JSONObject().put("target", target(id)).put("name", name)),
        )

    /** Splits a comma-separated tag list as typed by the user. */
    fun parseTags(text: String): List<String> =
        text.split(',').map(String::trim).filter(String::isNotEmpty)

    /** An item's tags from a list summary or item detail. */
    fun tags(item: JSONObject): List<String> {
        val tags = item.optJSONArray("tags") ?: return emptyList()
        return (0 until tags.length()).map(tags::getString)
    }

    /**
     * Enrolls Duo passcodes, and push approvals when [push] is set. A null [mode] uses the passcode
     * type Duo's reply names. A passcodes-only enrollment has no such reply and uses HOTP, like the
     * desktop app.
     */
    fun duoEnroll(id: Long, activation: String, mode: String?, push: Boolean, replace: Boolean) =
        if (push) {
            command(
                "duo",
                JSONObject()
                    .put(
                        "Enroll",
                        JSONObject()
                            .put("target", target(id))
                            .put("activation", activation)
                            .put("mode", nullable(mode?.let(::otpMode)))
                            .put("replace", replace),
                    ),
            )
        } else {
            command(
                "totp",
                JSONObject()
                    .put(
                        "Duo",
                        JSONObject()
                            .put("target", target(id))
                            .put("activation", activation)
                            .put("mode", otpMode(mode ?: "hotp")),
                    ),
            )
        }

    fun duoRequests(id: Long) =
        command("duo", JSONObject().put("Requests", JSONObject().put("target", target(id))))

    fun duoRespond(
        id: Long,
        requestId: String,
        fingerprint: String,
        approve: Boolean,
        code: String,
    ) =
        command(
            "duo",
            JSONObject()
                .put(
                    "Respond",
                    JSONObject()
                        .put("target", target(id))
                        .put("request_id", requestId)
                        .put("fingerprint", fingerprint)
                        .put("approve", approve)
                        .put("code", code),
                ),
        )

    fun duoRemove(id: Long) =
        command("duo", JSONObject().put("Remove", JSONObject().put("target", target(id))))

    private fun otpMode(mode: String) =
        if (mode.equals("totp", ignoreCase = true)) "Totp" else "Hotp"

    /** "totp", "hotp", or null, read from an item without consuming a code. */
    fun authenticatorMode(item: JSONObject): String? =
        (item.opt("otp_mode") as? String)?.lowercase()
}
