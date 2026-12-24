package dev.nelszack.passwordmanager

import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.*
import org.junit.Test

class OverlappedTest {
    private val executor = Executors.newSingleThreadExecutor()

    @After fun stop() = executor.shutdownNow().let {}

    @Test fun workStartsBeforeTheCallerFinishesAndIsJoinedWithItsResult() {
        val started = CountDownLatch(1)
        val check = Overlapped(executor, { started.countDown(); "android:apk-key-hash:x" })
        // The fake unlock is still in progress while verification runs.
        assertTrue(started.await(5, TimeUnit.SECONDS))
        assertEquals("android:apk-key-hash:x", check.await())
    }

    @Test fun aFailedVerificationFailsTheJoinWithItsOwnError() {
        val check = Overlapped<String>(executor, { error("This app is not authorized") })
        val error = assertThrows(IllegalStateException::class.java) { check.await() }
        assertEquals("This app is not authorized", error.message)
    }

    @Test fun cancellingSignalsTheWorkAndTheJoinNeverYieldsAnOrigin() {
        val release = CountDownLatch(1)
        val running = CountDownLatch(1)
        var signalled = false
        val check =
            Overlapped(
                executor,
                {
                    running.countDown()
                    release.await()
                    "late"
                },
                { signalled = true; release.countDown() },
            )
        assertTrue(running.await(5, TimeUnit.SECONDS))
        check.cancel()
        assertTrue(signalled)
        assertThrows(CancellationException::class.java) { check.await() }
    }
}
