package dev.nelszack.passwordmanager

import android.app.Activity
import android.app.Dialog
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import org.junit.Assert.assertTrue

/** Native widget navigation only; behavior assertions stay in the individual tests. */
class SyntheticScreen<A : Activity>(
    private val scenario: ActivityScenario<A>,
    private val vault: SyntheticVaultRule,
) {
    fun views(root: View): List<View> =
        listOf(root) +
            if (root is ViewGroup) (0 until root.childCount).flatMap { views(root.getChildAt(it)) }
            else emptyList()

    fun matches(view: View, text: String) =
        view is TextView && view.text.toString().lineSequence().any { it == text }

    /** The newest alert dialog a management screen has open. */
    fun latestDialog(): AlertDialog {
        var result: AlertDialog? = null
        scenario.onActivity { activity ->
            @Suppress("UNCHECKED_CAST")
            val dialogs =
                ManagementActivity::class
                    .java
                    .getDeclaredField("dialogs")
                    .apply { isAccessible = true }
                    .get(activity) as List<Dialog>
            result = dialogs.filterIsInstance<AlertDialog>().last()
        }
        return requireNotNull(result)
    }

    /**
     * Waits until [find] picks a view, then runs [action] on it in the same main-thread pass, so
     * what was found is what is acted on. Fails with [expected] and the texts shown.
     */
    private fun act(expected: String, find: (List<View>) -> View?, action: (View) -> Unit) {
        val end = SystemClock.elapsedRealtime() + 15000
        var done = false
        var shown = emptyList<String>()
        while (!done && SystemClock.elapsedRealtime() < end) {
            vault.drain()
            scenario.onActivity {
                val all = views(it.window.decorView)
                val target = find(all)
                if (target != null) {
                    action(target)
                    done = true
                } else shown = all.filterIsInstance<TextView>().map { view -> view.text.toString() }
            }
            if (!done) Thread.sleep(50)
        }
        assertTrue("$expected (shown ${shown.filter { it.isNotBlank() }})", done)
    }

    private fun clickable(view: View) =
        generateSequence(view) { it.parent as? View }.firstOrNull { it.isClickable }

    fun waitFor(text: String) =
        act("Expected synthetic control: $text", { all -> all.firstOrNull { matches(it, text) } }) {}

    fun click(text: String) =
        act(
            "Expected synthetic control: $text",
            { all ->
                all.filterIsInstance<Button>().firstOrNull { matches(it, text) }
                    // Navigation items are labelled views inside a clickable item.
                    ?: all.firstOrNull { matches(it, text) }?.let(::clickable)
            },
        ) {
            it.performClick()
        }

    /** Waits for the icon button described as [description]. */
    fun waitForDescribed(description: String) = described(description) {}

    fun clickDescribed(description: String) = described(description) { it.performClick() }

    private fun described(description: String, action: (View) -> Unit) =
        act(
            "Expected icon button: $description",
            { all -> all.firstOrNull { it.isClickable && it.contentDescription == description } },
            action,
        )

    /**
     * Taps the list row showing [text]. After a search the search field shows the same text, so
     * this waits for the row itself: the field alone must not satisfy the wait.
     */
    fun clickRow(text: String) =
        act(
            "Expected list row: $text",
            { all -> all.firstOrNull { it !is EditText && matches(it, text) }?.let(::clickable) },
        ) {
            it.performClick()
        }

    /** A field's label: Material fields keep it on the wrapping TextInputLayout. */
    fun label(input: EditText): String? {
        var parent = input.parent
        while (parent != null) {
            if (parent is com.google.android.material.textfield.TextInputLayout)
                return parent.hint?.toString()
            parent = parent.parent
        }
        return input.hint?.toString()
    }

    fun field(activity: Activity, hint: String): EditText? =
        views(activity.window.decorView).filterIsInstance<EditText>().firstOrNull {
            label(it) == hint
        }

    fun input(hint: String, value: String) {
        val end = SystemClock.elapsedRealtime() + 15000
        var done = false
        var seen = emptyList<String?>()
        while (!done && SystemClock.elapsedRealtime() < end) {
            vault.drain()
            scenario.onActivity { activity ->
                val target = field(activity, hint)
                if (target != null) {
                    target.setText(value)
                    done = true
                } else
                    seen =
                        views(activity.window.decorView).filterIsInstance<EditText>().map {
                            label(it)
                        }
            }
            if (!done) Thread.sleep(50)
        }
        assertTrue("Expected synthetic field: $hint (found $seen)", done)
    }

    fun back() {
        scenario.onActivity { activity ->
            views(activity.window.decorView)
                .first { it.contentDescription == "Go back" && it.isClickable }
                .performClick()
        }
    }
}
