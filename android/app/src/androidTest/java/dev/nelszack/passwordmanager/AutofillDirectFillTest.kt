package dev.nelszack.passwordmanager

import android.content.ComponentName
import android.content.Intent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Run alone: a separate test-APK form and cache-only vault exercise real Dataset authentication.
 */
@RunWith(AndroidJUnit4::class)
class AutofillDirectFillTest {
    companion object {
        @org.junit.ClassRule @JvmField val vault = SyntheticVaultRule("direct-fill")
    }

    private val automation
        get() = vault.instrumentation.uiAutomation

    private fun waitFor(
        timeoutMs: Long = 15000,
        predicate: (AccessibilityNodeInfo) -> Boolean,
    ): AccessibilityNodeInfo? {
        val end = android.os.SystemClock.elapsedRealtime() + timeoutMs
        fun find(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (predicate(node)) return node
            for (i in 0 until node.childCount) node.getChild(i)?.let {
                find(it)?.let { found ->
                    return found
                }
            }
            return null
        }
        while (android.os.SystemClock.elapsedRealtime() < end) {
            automation.rootInActiveWindow?.let {
                find(it)?.let { found ->
                    return found
                }
            }
            // Inline chips belong to the IME's window, not the login form.
            for (window in automation.windows) window.root?.let {
                find(it)?.let { found ->
                    return found
                }
            }
            Thread.sleep(100)
        }
        return null
    }

    private fun click(node: AccessibilityNodeInfo) {
        var current: AccessibilityNodeInfo? = node
        repeat(5) {
            val candidate = current ?: return@repeat
            if (
                candidate.isClickable &&
                    candidate.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            )
                return
            current = candidate.parent
        }
        error("Synthetic control was not clickable")
    }

    /**
     * Opens the synthetic form (a sign-up form when [signup]) and taps the suggestion matching
     * [isSuggestion], then runs [check]. The form and accessibility setup are always restored.
     */
    private fun withSyntheticForm(
        signup: Boolean,
        isSuggestion: (AccessibilityNodeInfo) -> Boolean,
        check: () -> Unit,
    ) {
        val context = vault.context
        val originalServiceInfo = automation.serviceInfo
        val client = vault.instrumentation.context.packageName
        try {
            automation.serviceInfo =
                automation.serviceInfo.apply {
                    flags =
                        flags or
                            android.accessibilityservice.AccessibilityServiceInfo
                                .FLAG_RETRIEVE_INTERACTIVE_WINDOWS
                }
            context.startActivity(
                Intent()
                    .setComponent(
                        ComponentName(client, SyntheticAutofillClientActivity::class.java.name)
                    )
                    .putExtra("signup", signup)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            // Inline suggestions ride on the keyboard. On a cold emulator the
            // keyboard can finish appearing after the one fill request, leaving
            // nothing to show; ask again, as a person taps the field again.
            var suggestion: AccessibilityNodeInfo? = null
            for (attempt in 1..3) {
                click(
                    requireNotNull(
                        waitFor {
                            it.text?.toString()?.equals("Request test suggestions", true) == true
                        }
                    )
                )
                suggestion = waitFor(timeoutMs = 10_000, predicate = isSuggestion)
                if (suggestion != null) break
            }
            assertNotNull("The synthetic suggestion must appear", suggestion)
            click(requireNotNull(suggestion))
            check()
        } finally {
            // Restore the accessibility configuration even if closing the test client fails.
            try {
                context.sendBroadcast(
                    Intent("dev.nelszack.passwordmanager.TEST_FINISH_CLIENT").setPackage(client)
                )
            } finally {
                automation.serviceInfo = originalServiceInfo
            }
        }
    }

    /** The synthetic form's assertion bits; it never reports field values. */
    private fun clientCheck(): Int {
        val checked = java.util.concurrent.CountDownLatch(1)
        var mask = -1
        vault.context.sendOrderedBroadcast(
            Intent("dev.nelszack.passwordmanager.TEST_CHECK_CLIENT")
                .setPackage(vault.instrumentation.context.packageName),
            null,
            object : android.content.BroadcastReceiver() {
                override fun onReceive(context: android.content.Context, intent: Intent) {
                    mask = resultCode
                    checked.countDown()
                }
            },
            android.os.Handler(android.os.Looper.getMainLooper()),
            -1,
            null,
            null,
        )
        assertTrue(
            "The synthetic form must answer its value check",
            checked.await(10, java.util.concurrent.TimeUnit.SECONDS),
        )
        return mask
    }

    @Test
    fun tappingAccountSuggestionFillsWithoutOpeningPicker() {
        val context = vault.context
        val client = vault.instrumentation.context.packageName
        vault.requireUnlocked()
        val origin = CallerIdentity.appOrigin(context, client)
        val scope = AutofillScope(client, origin, false)
        val username = "synthetic-inline-user"
        Vault.request("create", "password" to "Synthetic-Inline-Vault-9274!")
        Vault.command(
            VaultCommands.add(
                "Synthetic account",
                username,
                "synthetic-password",
                listOf(origin),
            )
        )
        Vault.autofillSession.grant(scope)
        withSyntheticForm(
            signup = false,
            isSuggestion = { node ->
                node.text?.toString() == username ||
                    node.contentDescription?.toString()?.startsWith("$username,") == true ||
                    node.text?.toString()?.startsWith("$username\n") == true
            },
        ) {
            val filled = waitFor {
                it.className?.toString() == "android.widget.EditText" &&
                    it.text?.toString() == username
            }
            assertNotNull("Tapping the suggestion must fill the synthetic username", filled)
            assertEquals(
                "Both synthetic fields must match (username=1, password=2)",
                3,
                clientCheck(),
            )
            assertTrue(Vault.autofillSession.allows(scope))
        }
    }

    @Test
    fun signupFormsOfferOneStrongPasswordForNewAndConfirmFields() {
        val title = AutofillSuggestions.GENERATED_TITLE
        withSyntheticForm(
            signup = true,
            isSuggestion = { node ->
                node.text?.toString() == title ||
                    node.contentDescription?.toString()?.startsWith("$title,") == true ||
                    node.text?.toString()?.startsWith("$title\n") == true
            },
        ) {
            val end = android.os.SystemClock.elapsedRealtime() + 15_000
            var mask = clientCheck()
            while (mask != 3 && android.os.SystemClock.elapsedRealtime() < end) {
                Thread.sleep(200)
                mask = clientCheck()
            }
            assertEquals(
                "A generated password must fill both fields (filled=1, confirmation agrees=2)",
                3,
                mask,
            )
        }
    }
}
