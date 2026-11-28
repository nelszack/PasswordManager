package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class SearchTimingTest {
    @Test
    fun fastSmallVaultsUseShorterDelaysAndClearingIsImmediate() {
        assertEquals(75L, SearchTiming.delayMillis("mail", 100, 5))
        assertEquals(120L, SearchTiming.delayMillis("mail", 1000, 25))
        assertEquals(220L, SearchTiming.delayMillis("mail", 10000, 5))
        assertEquals(220L, SearchTiming.delayMillis("mail", 100, 200))
        assertEquals(220L, SearchTiming.delayMillis("mail", null, null))
        assertEquals(0L, SearchTiming.delayMillis("  ", 10000, 200))
    }
}
