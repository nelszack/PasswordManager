package dev.nelszack.passwordmanager

import android.app.Application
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
    private val created = CountDownLatch(1)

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
        super.onStart()
    }
}
