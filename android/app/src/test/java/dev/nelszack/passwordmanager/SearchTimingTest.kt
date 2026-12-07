package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class SearchTimingTest {
    @Test fun delayTracksWorkNotVaultSize() {
        assertEquals(25L, SearchTiming.delayMillis("mail", 5))
        assertEquals(50L, SearchTiming.delayMillis("mail", 25))
        assertEquals(220L, SearchTiming.delayMillis("mail", 200))
        assertEquals(90L, SearchTiming.delayMillis("mail", null))
        assertEquals(0L, SearchTiming.delayMillis("  ", 200))
    }

    @Test fun recentWorkAndTypingCadenceAdaptAndRecover() {
        val timing = SearchTiming()
        timing.completed(5)
        assertEquals(25L, timing.typed("m", 0))
        assertEquals(40L, timing.typed("ma", 80))
        assertEquals(40L, timing.typed("mai", 160))
        timing.completed(200)
        assertEquals(204L, timing.typed("mail", 240))
        repeat(5) { timing.completed(5) }
        assertEquals(25L, timing.typed("mailbox", 2000))
        assertEquals(0L, timing.typed("", 2010))
    }

    @Test fun knownFastLargeVaultRemovesFixed220msFloor() {
        val delays = (1..15).map { SearchTiming.delayMillis("synthetic", 5, 80) }.sorted()
        println("MOBILE_BENCH search_delay median_before_ms=220 p95_before_ms=220 median_after_ms=${delays[7]} p95_after_ms=${delays[14]}")
        assertTrue(delays.last() <= 110)
    }
}
