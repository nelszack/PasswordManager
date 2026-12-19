package dev.nelszack.passwordmanager

import android.app.Application
import androidx.test.runner.AndroidJUnitRunner

/**
 * Binds [SyntheticStorage] before the application's own native work can run, so neither the
 * app's startup native call nor any test can fix the native storage root to the real vaults.
 * The binding runs on the app's worker, not the main thread (see [SyntheticStorage.bindFirst]);
 * tests start only once it is verified. If it cannot be verified, the process ends first.
 */
class SyntheticTestRunner : AndroidJUnitRunner() {
    override fun callApplicationOnCreate(app: Application) {
        SyntheticStorage.bindFirst(app)
        super.callApplicationOnCreate(app)
    }

    override fun onStart() {
        // The instrumentation thread: waiting here cannot stall app startup.
        SyntheticStorage.awaitBound()
        super.onStart()
    }
}
