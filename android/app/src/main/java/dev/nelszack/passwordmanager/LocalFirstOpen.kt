package dev.nelszack.passwordmanager

/** Starts sync only after the first local page is committed; late results need the same screen. */
internal class LocalFirstOpen<T>(
    private val current: () -> Boolean,
    private val sync: ((Result<T>) -> Unit) -> Unit,
    private val completed: (Result<T>) -> Unit,
) {
    private var started = false

    fun localReady() {
        if (started || !current()) return
        started = true
        sync { outcome -> if (current()) completed(outcome) }
    }
}
