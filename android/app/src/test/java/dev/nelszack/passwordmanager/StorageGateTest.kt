package dev.nelszack.passwordmanager

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class StorageGateTest {
    @Test
    fun aGateNeverClosedLetsEveryCallThrough() {
        val gate = StorageGate()
        assertFalse(gate.closed)
        gate.pass()
        gate.open()
        gate.pass()
    }

    @Test
    fun aClosedGateHoldsCallsUntilItOpens() {
        val gate = StorageGate()
        gate.close()
        assertTrue(gate.closed)
        val passed = CountDownLatch(1)
        val caller = Thread {
            gate.pass()
            passed.countDown()
        }
        caller.start()
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (!gate.isWaiting(caller) && System.nanoTime() < end) Thread.sleep(5)
        assertTrue("The call must wait at the closed gate", gate.isWaiting(caller))
        assertFalse(passed.await(200, TimeUnit.MILLISECONDS))
        gate.open()
        assertTrue(passed.await(10, TimeUnit.SECONDS))
        assertFalse(gate.closed)
        assertFalse(gate.isWaiting(caller))
        gate.pass()
    }

    @Test
    fun aGateClosesOnlyOnce() {
        val gate = StorageGate()
        gate.close()
        gate.open()
        assertThrows(IllegalStateException::class.java) { gate.close() }
    }
}
