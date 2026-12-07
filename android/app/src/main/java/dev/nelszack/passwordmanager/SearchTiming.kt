package dev.nelszack.passwordmanager

/** Recent completed work, rather than vault size, controls the typing delay. */
internal class SearchTiming {
    private var recentMillis: Long? = null
    private var previousKey: Long? = null
    private var cadenceMillis: Long? = null

    fun completed(millis: Long) {
        val sample = millis.coerceIn(0, 2000)
        recentMillis = recentMillis?.let { (it + sample) / 2 } ?: sample
    }

    fun typed(query: String, nowMillis: Long): Long {
        previousKey?.let { last ->
            val interval = (nowMillis - last).coerceAtLeast(0)
            if (interval <= 1000)
                cadenceMillis = cadenceMillis?.let { (it + interval) / 2 } ?: interval
            else cadenceMillis = null
        }
        previousKey = nowMillis
        return delayMillis(query, recentMillis, cadenceMillis)
    }

    companion object {
        fun delayMillis(query: String, recentMillis: Long?, cadenceMillis: Long? = null): Long {
            if (query.isBlank()) return 0
            val work = recentMillis ?: return 90
            // Coalesce a burst on slow devices, but never penalize a large fast vault.
            val cost = (work * 2).coerceIn(25, 220)
            val cadence = cadenceMillis?.let { (it / 2).coerceIn(25, 90) } ?: 25
            return maxOf(cost, cadence)
        }
    }
}
