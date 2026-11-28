package dev.nelszack.passwordmanager

/** Keep slow/unknown vaults conservative; use completed native work to tune typing delay. */
internal object SearchTiming {
    fun delayMillis(query: String, vaultSize: Int?, lastNativeMillis: Long?): Long =
        when {
            query.isBlank() -> 0L
            vaultSize == null || lastNativeMillis == null -> 220L
            vaultSize <= 200 && lastNativeMillis <= 16L -> 75L
            vaultSize <= 1000 && lastNativeMillis <= 40L -> 120L
            else -> 220L
        }
}
