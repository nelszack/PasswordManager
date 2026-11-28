package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class RevisionCacheTest {
    @Test
    fun bindingsAreReusedOnlyAtTheSameRevisionAndEvictionIsBounded() {
        val cache = RevisionCache<Any>(2)
        val one = Any()
        val two = Any()
        cache.put(1, 1, one)
        cache.put(2, 1, two)
        assertSame(one, cache.get(1, 1))
        cache.put(3, 1, Any())
        assertNull(cache.get(2, 1))
        assertNull(cache.get(1, 2))
        assertNull(cache.get(1, 1))
        cache.put(1, 2, two)
        assertSame(two, cache.get(1, 2))
    }
}
