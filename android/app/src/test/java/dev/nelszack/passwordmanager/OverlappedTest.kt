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

    /** Unlock and a network verification with fake durations, sequential versus overlapped. */
    @Test fun overlappingRemovesVerificationFromTheUnlockPath() {
        val unlockMs = 60L
        val verifyMs = 50L
        fun sequential(): Long {
            val start = System.nanoTime()
            Thread.sleep(unlockMs)
            Thread.sleep(verifyMs)
            return (System.nanoTime() - start) / 1_000_000
        }
        fun overlapped(): Long {
            val start = System.nanoTime()
            val check = Overlapped(executor, { Thread.sleep(verifyMs); "origin" })
            Thread.sleep(unlockMs)
            check.await()
            return (System.nanoTime() - start) / 1_000_000
        }
        val before = (1..15).map { sequential() }.sorted()
        val after = (1..15).map { overlapped() }.sorted()
        println(
            "MOBILE_BENCH passkey_preconsent_fake unlock_ms=$unlockMs verify_ms=$verifyMs " +
                "median_before_ms=${before[7]} p95_before_ms=${before[14]} " +
                "median_after_ms=${after[7]} p95_after_ms=${after[14]}"
        )
        assertTrue(after[7] < before[7])
    }
}
