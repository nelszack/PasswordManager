package dev.nelszack.passwordmanager

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.util.Log
import androidx.test.runner.AndroidJUnitRunner
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Keeps every native storage call of the process out of the real vaults. Before the
 * application exists it closes the [NativeGate] and starts binding [SyntheticStorage]
 * (off the main thread, see [SyntheticStorage.bindFirst]). After the application is created it
 * fires [StartupProbes], native calls made the way the app's services make them. Tests start,
 * and the gate opens, only once the synthetic root is bound and verified. If it cannot be
 * verified, the process ends with the gate still closed.
 */
class SyntheticTestRunner : AndroidJUnitRunner() {
    private companion object {
        const val TAG = "SyntheticTestRunner"
    }

    private val created = CountDownLatch(1)

    // The gate closes here, before Application.onCreate but after content providers were
    // created: a provider that reaches native code (Vault) in its onCreate would pass first.
    // None does today; keep it that way, or close the gate earlier for it.
    override fun callApplicationOnCreate(app: Application) {
        SyntheticStorage.bindFirst(app)
        try {
            super.callApplicationOnCreate(app)
            StartupProbes.fire()
        } finally {
            created.countDown()
        }
    }

    override fun onStart() {
        // The instrumentation thread, which may start before the application is created: waiting
        // here cannot stall app startup.
        check(created.await(5, TimeUnit.MINUTES)) { "The application was not created in time" }
        SyntheticStorage.awaitBound()
        StartupProbes.openGateOnceWaiting()
        // Tests (and the rule's own probe file) start only after the startup probes took their
        // listing of the still-empty synthetic root. A probe still running could list files
        // tests create, or hold native state the rule needs: then no test runs at all.
        if (!StartupProbes.awaitFinished()) {
            refuse(
                "Startup probes did not finish in time (" +
                    StartupProbes.all.filterNot { it.finished }.joinToString { it.name } +
                    "); refusing to run tests"
            )
            return
        }
        super.onStart()
    }

    /** Ends the instrumentation run without starting JUnit, reporting [message]. */
    private fun refuse(message: String) {
        Log.e(TAG, message)
        finish(
            Activity.RESULT_CANCELED,
            Bundle().apply {
                putString(REPORT_KEY_STREAMRESULT, "$message\n")
                putString("shortMsg", message)
            },
        )
    }
}
