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

    fun page(result: JSONObject, offset: Int): Boolean {
        if (offset != 0 && (result.getLong("revision") != revision || offset != rows.size))
            return false
        val next = result.getJSONArray("items").objects()
        val merged = if (offset == 0) next else rows + next
        if (merged.map { it.getLong("id") }.toSet().size != merged.size) return false
        rows = merged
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
        total = delta.getInt("total")
        revision = delta.getLong("revision")
        cursor = delta.getString("cursor")
        delta.optJSONObject("facets")?.let { facets = it }
        return true
    }

    fun clear() {
        rows = emptyList()
        total = 0
        revision = 0
        cursor = null
        facets = null
    }
}

internal fun JSONArray.objects(): List<JSONObject> = (0 until length()).map(::getJSONObject)
