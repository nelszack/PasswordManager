package dev.nelszack.passwordmanager

import org.json.JSONArray
import org.json.JSONObject

/** Public summaries only. A cursor belongs to one unlocked vault snapshot. */
internal class VaultListModel {
    var rows: List<JSONObject> = emptyList()
        private set

    var total = 0
        private set

    var revision = 0L
        private set

    var cursor: String? = null
        private set

    var facets: JSONObject? = null
        private set

    /** IDs in [rows], kept alongside so each appended page checks only its own rows. */
    private var ids: HashSet<Long> = HashSet()

    fun page(result: JSONObject, offset: Int): Boolean {
        if (offset != 0 && (result.getLong("revision") != revision || offset != rows.size))
            return false
        val next = result.getJSONArray("items").objects()
        val known = if (offset == 0) emptySet() else ids
        val added = HashSet<Long>(next.size * 2)
        if (!next.all { val id = it.getLong("id"); id !in known && added.add(id) }) return false
        if (offset == 0) ids = added else ids.addAll(added)
        // Always a new list: the adapter may still be diffing the previous rows.
        rows = if (offset == 0) next else ArrayList<JSONObject>(rows.size + next.size).apply {
            addAll(rows)
            addAll(next)
        }
        total = result.getInt("total")
        revision = result.getLong("revision")
        cursor = result.opt("cursor") as? String
        result.optJSONObject("facets")?.let { facets = it }
        return true
    }

    fun patch(delta: JSONObject): Boolean {
        val known = rows.associateBy { it.getLong("id") }.toMutableMap()
        delta.getJSONArray("items").objects().forEach { known[it.getLong("id")] = it }
        val order = delta.getJSONArray("order")
        val result = ArrayList<JSONObject>(order.length())
        val ids = HashSet<Long>()
        for (i in 0 until order.length()) {
            val id = order.getLong(i)
            if (!ids.add(id)) return false
            result.add(known[id] ?: return false)
        }
        rows = result
        this.ids = ids
        total = delta.getInt("total")
        revision = delta.getLong("revision")
        cursor = delta.getString("cursor")
        delta.optJSONObject("facets")?.let { facets = it }
        return true
    }

    fun clear() {
        rows = emptyList()
        ids = HashSet()
        total = 0
        revision = 0
        cursor = null
        facets = null
    }
}

internal fun JSONArray.objects(): List<JSONObject> = (0 until length()).map(::getJSONObject)

internal fun JSONArray.strings(): List<String> = (0 until length()).map(::getString)
