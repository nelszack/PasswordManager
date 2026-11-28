package dev.nelszack.passwordmanager

/** Small, screen-local cache. A changed item revision always requires a fresh binding. */
internal class RevisionCache<T>(private val capacity: Int) {
    private data class Entry<T>(val revision: Long, val value: T)

    private val entries = LinkedHashMap<Long, Entry<T>>(16, 0.75f, true)

    init {
        require(capacity > 0)
    }

    fun get(id: Long, revision: Long): T? {
        val entry = entries[id] ?: return null
        if (entry.revision != revision) {
            entries.remove(id)
            return null
        }
        return entry.value
    }

    fun put(id: Long, revision: Long, value: T) {
        entries[id] = Entry(revision, value)
        while (entries.size > capacity) entries.remove(entries.keys.first())
    }
}
