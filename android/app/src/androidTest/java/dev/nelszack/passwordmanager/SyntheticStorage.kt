package dev.nelszack.passwordmanager

import android.content.Context
import android.util.Log
import java.io.File
import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/**
 * The native storage root of a test process. JNI fixes its storage root at the first native call
 * and keeps it for the life of the process, and the app makes such a call as it starts (and
 * passes the real `files/vaults` with every request). So [SyntheticTestRunner] closes the
 * [NativeGate] before the application exists, binds this cache directory, and opens the gate
 * only once [verify] proves the bound root is this directory.
 */
object SyntheticStorage {
    private const val PREFIX = "synthetic-storage-"
    private const val TAG = "SyntheticStorage"
    @Volatile private var bound: File? = null
    @Volatile private var started = false
    private val ready = CountDownLatch(1)

    /** Whether the binding ran on the main thread; it must not (see [bindFirst]). */
    @Volatile
    var boundOnMainThread: Boolean? = null
        private set

    /**
     * This process's storage root, once [bindFirst] has bound and verified it. Waits for that;
     * a failed binding has already ended the process.
     */
    val directory: File
        get() {
            check(started) { "Run instrumentation tests with ${SyntheticTestRunner::class.java.name}" }
            check(ready.await(5, TimeUnit.MINUTES)) { "Synthetic storage was not bound in time" }
            return checkNotNull(bound) { "Synthetic storage was not bound" }
        }

    /**
     * Closes the [NativeGate], then binds synthetic storage on a background thread: loading the
     * native library can outlast the process start timeout on a cold, IO-bound boot, so this
     * must not run on the main thread. Every other native storage call in the process (the app's
     * startup work, autofill and credential services, tests) waits at the gate until
     * [SyntheticTestRunner] opens it after this binding is verified. A binding that cannot be
     * verified kills the process with the gate still closed. Call before the application exists.
     */
    fun bindFirst(context: Context) {
        check(!started) { "Synthetic storage is already bound" }
        started = true
        NativeGate.close()
        Thread(
                {
                    try {
                        bind(context)
                        ready.countDown()
                    } catch (error: Throwable) {
                        Log.e(TAG, "Refusing to run instrumentation tests", error)
                        android.os.Process.killProcess(android.os.Process.myPid())
                    }
                },
                "synthetic-storage-bind",
            )
            .start()
    }

    /**
     * Waits until [bindFirst] finished; tests must not start before. The runner may call this
     * before [bindFirst] has even been called (its start runs beside application creation).
     */
    fun awaitBound() {
        check(ready.await(5, TimeUnit.MINUTES)) { "Synthetic storage was not bound in time" }
    }

    /** Makes a fresh directory the native storage root. */
    private fun bind(context: Context) {
        boundOnMainThread = android.os.Looper.myLooper() == android.os.Looper.getMainLooper()
        sweep(context)
        val directory = context.cacheDir.resolve(PREFIX + UUID.randomUUID())
        check(directory.mkdirs()) { "Could not create synthetic storage" }
        bound = directory
        // The process's first native storage call, past the closed gate.
        verifyRoot(context, directory, NativeBridge::bindStorage)
    }

    /**
     * Throws unless the native storage root is [directory]: a uniquely named probe file placed
     * there must be listed by the native `vaults` request. Lists names only; opens nothing.
     */
    fun verify(context: Context) = verifyRoot(context, directory)

    private fun verifyRoot(
        context: Context,
        root: File,
        call: (Context, String, String) -> String = NativeBridge::request,
    ) {
        val directory = root.canonicalFile
        val real = context.filesDir.canonicalFile
        check(!directory.startsWith(real)) { "Synthetic storage must not be inside $real" }
        val probe = directory.resolve("isolation-probe-${UUID.randomUUID()}.enc")
        check(probe.createNewFile()) { "Could not create the storage probe" }
        try {
            val reply =
                JSONObject(
                    call(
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

    /**
     * Removes synthetic storage earlier processes left in the cache (one instrumentation process
     * runs at a time), never the directory bound now. See [remove].
     */
    fun sweep(context: Context) {
        val current = bound
        context.cacheDir.listFiles { file -> file.name.startsWith(PREFIX) }?.forEach {
            if (it != current) remove(context, it)
        }
    }

    /**
     * Deletes [target] and everything under it without following a symbolic link: a link,
     * wherever it is, is deleted as a link and its target is left alone. [target] must be inside
     * the app's cache, and so must every directory the walk enters (checked on its real path), so
     * no cleanup can reach the vaults in `files`. A missing [target] is fine.
     *
     * Residual race, accepted: each delete checks its parent's real path and then deletes by
     * path, so code swapping an ancestor for a link between the two could redirect it. That needs
     * same-UID code changing the app's cache during a test run, which could delete the vaults
     * itself, and Android offers no descriptor-relative deletion (SecureDirectoryStream). Each
     * delete re-checks the parent afterwards and fails the run loudly if it moved.
     */
    fun remove(context: Context, target: File) {
        val cache = context.cacheDir.canonicalFile.toPath()
        val path = target.absoluteFile.toPath()
        fun inside(real: Path) = real.startsWith(cache) && real != cache
        // Deletes one entry whose own location, whatever it is, must be in the cache.
        fun deleteChecked(entry: Path) {
            val parent = entry.parent.toRealPath()
            check(inside(parent.resolve(entry.fileName))) {
                "Refusing to delete $entry: it is not inside $cache"
            }
            Files.delete(entry)
            check(entry.parent.toRealPath() == parent) {
                "$entry's directory changed while it was deleted; stopping cleanup"
            }
        }
        check(inside(path.parent.toRealPath().resolve(path.fileName))) {
            "Refusing to delete $target: it is not inside $cache"
        }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return
        if (Files.isSymbolicLink(path) || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            deleteChecked(path)
            return
        }
        // walkFileTree does not follow links by default: they arrive in visitFile as links.
        Files.walkFileTree(
            path,
            object : SimpleFileVisitor<Path>() {
                override fun preVisitDirectory(
                    directory: Path,
                    attributes: BasicFileAttributes,
                ): FileVisitResult {
                    check(!attributes.isSymbolicLink && inside(directory.toRealPath())) {
                        "Refusing to delete $directory: it is not inside $cache"
                    }
                    return FileVisitResult.CONTINUE
                }

                override fun visitFile(file: Path, attributes: BasicFileAttributes): FileVisitResult {
                    deleteChecked(file)
                    return FileVisitResult.CONTINUE
                }

                override fun postVisitDirectory(directory: Path, error: IOException?): FileVisitResult {
                    if (error != null) throw error
                    deleteChecked(directory)
                    return FileVisitResult.CONTINUE
                }
            },
        )
    }

    /** The guard itself: [listed] (the bound root's vaults) must include [probe]. */
    fun requireIsolated(listed: List<String>, probe: String) {
        check(probe in listed) {
            "Refusing to run: native storage is not this process's synthetic directory, so a " +
                "test could reach real vaults (${listed.size} vault files listed there)"
        }
    }
}
