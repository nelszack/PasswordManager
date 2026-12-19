package dev.nelszack.passwordmanager

import android.app.Application
import androidx.test.runner.AndroidJUnitRunner

/**
 * Binds [SyntheticStorage] before the application is created, so neither the app's startup
 * native call nor any test can fix the native storage root to the real vaults. If the binding
 * cannot be verified, the process fails before any test runs.
 */
class SyntheticTestRunner : AndroidJUnitRunner() {
    override fun callApplicationOnCreate(app: Application) {
        SyntheticStorage.bind(app)
        super.callApplicationOnCreate(app)
    }
}
