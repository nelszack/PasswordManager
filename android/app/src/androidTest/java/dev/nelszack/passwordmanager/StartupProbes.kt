package dev.nelszack.passwordmanager

import android.os.SystemClock
import org.json.JSONArray

/**
 * Native calls fired the way the app's services fire them while application startup is still
 * binding synthetic storage: the credential service's `status` check on [Vault.services] and
 * autofill's rule load ([AutofillRules.login], from `Forms.scan`) on a thread of its own. Each
 * must wait at the closed [NativeGate] and then reach the synthetic root, never `files/vaults`.
 * [SyntheticTestRunner] fires them; [StorageIsolationTest] checks the records.
 */
object StartupProbes {
    class Probe(val name: String) {
        @Volatile var thread: Thread? = null
        @Volatile var result: Result<Any>? = null
        /** Whether this probe was waiting at the gate when it opened. */
        @Volatile var blockedAtGate = false
        @Volatile var finishedAt = 0L

        fun run(work: () -> Any) {
            thread = Thread.currentThread()
            result = runCatching(work)
            finishedAt = SystemClock.elapsedRealtimeNanos()
        }
    }

    val credentials = Probe("credential service status")
    val autofill = Probe("autofill rules")
    val all = listOf(credentials, autofill)
    @Volatile var openedAt = 0L
        private set

    fun fire() {
        Vault.services.execute {
            credentials.run {
                Vault.json("status")
                // What the root holds: synthetic storage is empty, real storage need not be.
                Vault.request("vaults") as JSONArray
            }
        }
        Thread({ autofill.run { AutofillRules.login() } }, "autofill-startup-probe").start()
    }

    /** Waits (bounded) until every probe waits at the closed gate, then opens it. */
    fun openGateOnceWaiting() {
        val end = SystemClock.elapsedRealtime() + 60_000
        fun waiting(probe: Probe) = probe.thread?.let(NativeGate::isWaiting) == true
        while (!all.all(::waiting) && SystemClock.elapsedRealtime() < end) Thread.sleep(10)
        all.forEach { it.blockedAtGate = waiting(it) && it.result == null }
        openedAt = SystemClock.elapsedRealtimeNanos()
        NativeGate.open()
    }

    /** Waits (bounded) for every probe to finish. */
    fun awaitFinished() {
        val end = SystemClock.elapsedRealtime() + 60_000
        while (all.any { it.result == null } && SystemClock.elapsedRealtime() < end)
            Thread.sleep(10)
    }
}
