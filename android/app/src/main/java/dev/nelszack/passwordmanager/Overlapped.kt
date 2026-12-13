package dev.nelszack.passwordmanager

import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask

/**
 * Work that starts at once on [executor] and is joined later with [await], so it overlaps
 * whatever the caller does meanwhile (the passkey provider's caller verification overlaps the
 * user's unlock). [await] rethrows the work's own failure; after [cancel] it throws
 * [java.util.concurrent.CancellationException].
 */
internal class Overlapped<T>(
    executor: Executor,
    work: () -> T,
    private val onCancel: () -> Unit = {},
) {
    private val task = FutureTask(work).also { executor.execute(it) }

    fun await(): T =
        try {
            task.get()
        } catch (error: ExecutionException) {
            throw error.cause ?: error
        }

    fun cancel() {
        // Settle the task as cancelled before signalling the work: the signal can let the work
        // finish at once, and if it finished first the join would still yield its result.
        task.cancel(true)
        onCancel()
    }
}
