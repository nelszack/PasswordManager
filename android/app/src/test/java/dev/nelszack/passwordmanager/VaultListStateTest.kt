package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class VaultListStateTest {
    @Test
    fun aFailedRefreshNeverLeavesTheListLoading() {
        val loader = ListLoader()
        val token = loader.restart(ListLoader.Phase.Refreshing)
        assertTrue(loader.busy)
        // The refresh used to throw past its completion and stay loading, so paging stopped.
        assertTrue(loader.finish(token, ok = false))
        assertEquals(ListLoader.Phase.Failed, loader.phase)
        assertFalse(loader.busy)
        assertTrue(loader.more(token))
        assertEquals(ListLoader.Phase.LoadingMore, loader.phase)
    }

    @Test
    fun onlyTheCurrentQueryPagesOrFinishes() {
        val loader = ListLoader()
        val old = loader.restart(ListLoader.Phase.LoadingFirst)
        assertFalse(loader.more(old))
        loader.cancel()
        assertFalse(loader.busy)
        assertFalse(loader.finish(old, ok = true))
        assertFalse(loader.more(old))
        val next = loader.restart(ListLoader.Phase.LoadingFirst)
        assertTrue(loader.finish(next, ok = true))
        assertTrue(loader.more(next))
        assertFalse(loader.more(next))
    }

    @Test
    fun filtersKeyTheCachedListAndClearTogether() {
        val filters = ListFilters()
        assertFalse(filters.filtered)
        val unfiltered = filters.key()
        filters.query = "bank"
        filters.favorites = true
        filters.selecting = true
        filters.selectedIds += 3L
        assertTrue(filters.filtered)
        assertNotEquals(unfiltered, filters.key())
        filters.clearFilters()
        filters.endSelection()
        assertEquals(unfiltered, filters.key())
        assertTrue(filters.selectedIds.isEmpty())
    }

    @Test
    fun theChosenOrderReloadsTheListAndSurvivesClearingFilters() {
        val filters = ListFilters()
        val byName = filters.key()
        filters.sort = ListSort.Changed
        assertNotEquals("a cached list in another order is not reused", byName, filters.key())
        filters.clearFilters()
        assertEquals(ListSort.Changed, filters.sort)
        assertFalse("an order hides nothing", filters.filtered)
        for (sort in ListSort.entries) assertEquals(sort, ListSort.saved(sort.name))
        assertEquals(ListSort.Name, ListSort.saved(null))
        assertEquals(ListSort.Name, ListSort.saved("removed-order"))
    }
}
