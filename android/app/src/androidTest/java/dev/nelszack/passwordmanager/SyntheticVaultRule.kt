package dev.nelszack.passwordmanager

import android.app.Activity
import android.app.KeyguardManager
import android.content.Intent
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.rules.ExternalResource

/**
 * Class-scoped synthetic vault storage: the process's [SyntheticStorage], verified before any
 * test runs and removed afterwards. JNI keeps its first storage root, so run each class in a
 * fresh process. [label] names the class's storage in failures.
 */
class SyntheticVaultRule(private val label: String) : ExternalResource() {
    val instrumentation
        get() = InstrumentationRegistry.getInstrumentation()

    val context
        get() = instrumentation.targetContext

    private lateinit var directory: File
    private val scenarios = mutableListOf<ActivityScenario<*>>()

    companion object {
        private var bound = false
    }

    override fun before() {
        check(!bound) {
            "$label: run each synthetic vault test class in a fresh instrumentation process"
        }
        bound = true
        directory = SyntheticStorage.directory
        // Refuse to run unless native storage is provably this directory, never real vaults.
        SyntheticStorage.verify(context)
        try {
            assertTrue("$label: synthetic storage must initialize", reply("status").getBoolean("ok"))
        } catch (error: Throwable) {
            runCatching { after() }.exceptionOrNull()?.let(error::addSuppressed)
            throw error
        }
    }

    fun reply(op: String, vararg args: Pair<String, Any?>): JSONObject {
        val request = JSONObject().put("op", op)
        args.forEach { (key, value) -> request.put(key, value) }
        return JSONObject(NativeBridge.request(context, directory.absolutePath, request.toString()))
    }

    /** [reply] for a request taking key material, which only travels as raw bytes. */
    fun replyWithKey(op: String, key: ByteArray, vararg args: Pair<String, Any?>): JSONObject {
        val request = JSONObject().put("op", op)
        args.forEach { (name, value) -> request.put(name, value) }
        val frame =
            NativeBridge.requestBytes(context, directory.absolutePath, request.toString(), null, key)
        key.fill(0)
        val length = java.nio.ByteBuffer.wrap(frame, 0, 4).int
        return JSONObject(String(frame, 4, length, Charsets.UTF_8)).also { frame.fill(0) }
    }

    fun requireUnlocked() {
        assertFalse(
            "Unlock the device for synthetic UI checks",
            context.getSystemService(KeyguardManager::class.java).isKeyguardLocked,
        )
    }

    fun drain() {
        instrumentation.waitForIdleSync()
        Vault.worker.submit {}.get(10, TimeUnit.SECONDS)
        instrumentation.waitForIdleSync()
    }

    fun <A : Activity> launch(type: Class<A>): ActivityScenario<A> =
        ActivityScenario.launch(type).also(scenarios::add)

    fun <A : Activity> launch(intent: Intent): ActivityScenario<A> =
        ActivityScenario.launch<A>(intent).also(scenarios::add)

    override fun after() {
        val errors = mutableListOf<Throwable>()
        fun clean(action: () -> Unit) {
            try {
                action()
            } catch (error: Throwable) {
                errors.add(error)
            }
        }
        scenarios.asReversed().forEach { scenario -> clean { scenario.close() } }
        scenarios.clear()
        clean { drain() }
        clean { Vault.request("lock") }
        clean {
            SyntheticStorage.remove(context, directory)
        }
        errors.firstOrNull()?.let { first ->
            errors.drop(1).forEach(first::addSuppressed)
            throw first
        }
    }
}
