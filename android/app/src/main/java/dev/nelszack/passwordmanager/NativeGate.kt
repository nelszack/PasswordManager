package dev.nelszack.passwordmanager

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch

/**
 * Holds back native calls that could choose the vault storage root until it is chosen. Rust
 * fixes the root at the first call that reaches storage and keeps it for the process. The app
 * never closes this gate: every call passes at once. An instrumentation runner closes it before
 * the application is created, binds its own synthetic root through [NativeBridge.bindStorage],
 * and only then opens it, so no app thread can fix the root to the real vaults first.
 * Kept apart from [NativeBridge] so closing it does not load the native library.
 */
internal object NativeGate : StorageGate()

/** The gate itself, for [NativeGate] and JVM tests. */
internal open class StorageGate {
    @Volatile private var latch: CountDownLatch? = null
    private val waiting = ConcurrentHashMap.newKeySet<Thread>()

    /** True while closed: native storage calls wait. */
    val closed: Boolean
        get() = latch?.count == 1L

    /** Closes the gate; only before any native call, and only once per process. */
    fun close() {
        check(latch == null) { "The native storage gate closes only once" }
        latch = CountDownLatch(1)
    }

    fun open() {
        latch?.countDown()
    }

    /** Whether [thread] is waiting at the gate now. */
    fun isWaiting(thread: Thread): Boolean = thread in waiting

    /** Returns once native storage calls may run: at once unless the gate was closed. */
    fun pass() {
        val gate = latch ?: return
        if (gate.count == 0L) return
        val thread = Thread.currentThread()
        waiting.add(thread)
        try {
            gate.await()
        } finally {
            waiting.remove(thread)
        }
    }
}
