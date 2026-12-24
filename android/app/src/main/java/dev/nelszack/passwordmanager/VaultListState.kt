package dev.nelszack.passwordmanager

/** The orders the vault list offers; [field] and [descending] are the shared list options. */
internal enum class ListSort(val label: String, val field: String, val descending: Boolean) {
    Name("Name (A to Z)", "name", false),
    NameReversed("Name (Z to A)", "name", true),
    Changed("Recently changed", "modified", true),
    Added("Recently added", "created", true),
    OldestPassword("Oldest password", "password-age", false);

    companion object {
        /** The order saved as [name], or the default for a missing or unknown one. */
        fun saved(name: String?) = entries.firstOrNull { it.name == name } ?: Name
    }
}

/** A list query; a cached list is shown again only for the same key. */
internal data class ListKey(
    val query: String,
    val kind: String?,
    val tag: String?,
    val favorites: Boolean,
    val selecting: Boolean,
    val sort: ListSort = ListSort.Name,
)

/**
 * The vault list's search, filters and selection. The screen replaces it as a whole when the vault
 * locks, so nothing is reset field by field.
 */
internal class ListFilters {
    var query = ""
    var kind: String? = null
    var tag: String? = null
    /** Favorites combine with the type, tag, and text filters. */
    var favorites = false
    /** The order is a saved preference, so clearing the filters keeps it. */
    var sort = ListSort.Name
    /** Selection mode, and the chosen item IDs (like the desktop app). */
    var selecting = false
    val selectedIds = linkedSetOf<Long>()

    val filtered
        get() = query.isNotBlank() || kind != null || tag != null || favorites

    fun key() = ListKey(query, kind, tag, favorites, selecting, sort)

    fun clearFilters() {
        query = ""
        kind = null
        tag = null
        favorites = false
    }

    fun endSelection() {
        selecting = false
        selectedIds.clear()
    }
}

/**
 * Where loading the vault list stands. Each load belongs to one query ([restart]); a later query,
 * typing, or leaving the page ([cancel]) makes earlier work stale. Every load ends in [finish],
 * whatever happened, so a failure can never leave the list loading forever.
 */
internal class ListLoader {
    enum class Phase {
        Idle,
        LoadingFirst,
        LoadingMore,
        Refreshing,
        Failed,
    }

    var phase = Phase.Idle
        private set

    private var query = 0L

    val busy
        get() = phase == Phase.LoadingFirst || phase == Phase.LoadingMore || phase == Phase.Refreshing

    /** Starts a new query (search, filter, refresh or selection check); returns its token. */
    fun restart(phase: Phase): Long {
        require(phase == Phase.LoadingFirst || phase == Phase.Refreshing)
        query++
        this.phase = phase
        return query
    }

    /** Starts loading the next page of [token]'s query, unless it is stale or something loads. */
    fun more(token: Long): Boolean {
        if (token != query || busy) return false
        phase = Phase.LoadingMore
        return true
    }

    fun isCurrent(token: Long) = token == query

    /** Ends [token]'s load. False (and nothing changes) when a newer query replaced it. */
    fun finish(token: Long, ok: Boolean): Boolean {
        if (token != query) return false
        phase = if (ok) Phase.Idle else Phase.Failed
        return true
    }

    /** Work in flight no longer applies (typing, or the page went away). */
    fun cancel() {
        query++
        phase = Phase.Idle
    }
}
