package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class ScreenStateTest {
    @Test
    fun unlockOptionsBelongToOneRequest() {
        val original = UnlockRequest({}, originalOnly = true, autoBiometric = true)
        // Biometrics never start by themselves for an original-credential unlock.
        assertFalse(original.takeAutoBiometric())
        // Cancelling it cannot affect the next request, which has its own options.
        val next = UnlockRequest({}, originalOnly = false, autoBiometric = true)
        assertFalse(next.originalOnly)
        assertTrue(next.takeAutoBiometric())
        assertFalse(next.takeAutoBiometric())
        assertFalse(UnlockRequest({}, originalOnly = false, autoBiometric = false).takeAutoBiometric())
    }

    @Test
    fun aSubmissionRunsOnceAtATimeAndRetriesOnlyByHand() {
        val submission = Submission()
        assertTrue(submission.begin())
        assertTrue(submission.busy)
        assertFalse(submission.begin())
        submission.failed()
        assertEquals(Submission.State.Ready, submission.state)
        assertTrue(submission.begin())
        submission.finished()
        assertFalse(submission.begin())
        assertEquals(Submission.State.Finished, submission.state)
    }

    private class FakeHandler {
        val posted = mutableMapOf<Runnable, Long>()
        val scope = PageScope({ task, delay -> posted[task] = delay }, { posted.remove(it) })

        fun runAll() = posted.keys.toList().forEach { posted.remove(it)?.let { _ -> it.run() } }
    }

    @Test
    fun aRevealHidesItselfAndIsCancelledWithItsPage() {
        val handler = FakeHandler()
        var concealed = 0
        val reveal = Reveal(handler.scope, 15_000) { concealed++ }
        reveal.show()
        assertEquals(15_000L, handler.posted.values.single())
        handler.runAll()
        assertFalse(reveal.isShown)
        assertEquals(1, concealed)
        reveal.show()
        reveal.hide()
        assertTrue(handler.posted.isEmpty())
        assertEquals(2, concealed)
        reveal.show()
        handler.scope.dispose()
        assertTrue(handler.posted.isEmpty())
        handler.scope.schedule(1, Runnable {})
        assertTrue(handler.posted.isEmpty())
    }
}
