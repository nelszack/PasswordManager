package dev.nelszack.passwordmanager

import android.content.Context
import java.io.File
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

/**
 * The native storage root of a test process. JNI fixes its storage root at the first native call
 * and keeps it for the life of the process, and the app makes such a call as it starts (and
 * passes the real `files/vaults` with every request). So [SyntheticTestRunner] binds this cache
 * directory before the application is created, and [verify] refuses to go on unless the bound
 * root is provably this directory. Instrumentation tests can never reach the app's real vaults.
 */
object SyntheticStorage {
    private const val PREFIX = "synthetic-storage-"
    @Volatile private var bound: File? = null

    /** This process's storage root; only [SyntheticTestRunner] sets it. */
    val directory: File
        get() =
            checkNotNull(bound) {
                "Run instrumentation tests with ${SyntheticTestRunner::class.java.name}"
            }

    /** Makes a fresh directory the native storage root. Call before any other native call. */
    fun bind(context: Context) {
        check(bound == null) { "Synthetic storage is already bound" }
        // One instrumentation process runs at a time; earlier ones may have left theirs.
        context.cacheDir.listFiles { file -> file.name.startsWith(PREFIX) }?.forEach {
            it.deleteRecursively()
        }
        val directory = context.cacheDir.resolve(PREFIX + UUID.randomUUID())
        check(directory.mkdirs()) { "Could not create synthetic storage" }
        bound = directory
        verify(context)
    }

    /**
     * Throws unless the native storage root is [directory]: a uniquely named probe file placed
     * there must be listed by the native `vaults` request. Lists names only; opens nothing.
     */
    fun verify(context: Context) {
        val directory = directory.canonicalFile
        val real = context.filesDir.canonicalFile
        check(!directory.startsWith(real)) { "Synthetic storage must not be inside $real" }
        val probe = directory.resolve("isolation-probe-${UUID.randomUUID()}.enc")
        check(probe.createNewFile()) { "Could not create the storage probe" }
        try {
            val reply =
                JSONObject(
                    NativeBridge.call(
                        context,
                        directory.absolutePath,
                        JSONObject().put("op", "vaults").toString(),
                    )
                )
            check(reply.getBoolean("ok")) { "Synthetic storage did not answer" }
            val listed = reply.getJSONArray("data").let { names: JSONArray ->
                (0 until names.length()).map(names::getString)
            }
            requireIsolated(listed, probe.name)
        } finally {
            probe.delete()
        }
    }

    /** The guard itself: [listed] (the bound root's vaults) must include [probe]. */
    fun requireIsolated(listed: List<String>, probe: String) {
        check(probe in listed) {
            "Refusing to run: native storage is not this process's synthetic directory, so a " +
                "test could reach real vaults (${listed.size} vault files listed there)"
        }
    }
}
