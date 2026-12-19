package dev.nelszack.passwordmanager

import android.text.GetChars
import org.junit.Assert.*
import org.junit.Test

class KeyMaterialTest {
    /** Text the way an Editable hands it over: through [GetChars], never as a String. */
    private class Typed(private val chars: CharArray) : CharSequence, GetChars {
        var copiedOut = false

        override val length
            get() = chars.size

        override fun get(index: Int) = chars[index]

        override fun subSequence(startIndex: Int, endIndex: Int) =
            throw AssertionError("no substring copies")

        override fun toString() = throw AssertionError("no String copies")

        override fun getChars(start: Int, end: Int, dest: CharArray, destoff: Int) {
            copiedOut = true
            chars.copyInto(dest, destoff, start, end)
        }
    }

    @Test
    fun encodesTypedTextAsUtf8WithoutMakingAString() {
        for (password in listOf("", "Cedar-Lantern-Quartz-9274!", "Pässwörd ünïcode", "κλειδί 🔑 鍵")) {
            val typed = Typed(password.toCharArray())
            assertArrayEquals(password.toByteArray(Charsets.UTF_8), KeyMaterial.utf8(typed))
            assertTrue(typed.copiedOut)
        }
        // Plain CharSequences (a TextView's text) are read character by character.
        assertArrayEquals("x🔑".toByteArray(), KeyMaterial.utf8(StringBuilder("x🔑")))
    }

    @Test
    fun refusesUnpairedSurrogatesInsteadOfReplacingThem() {
        for (broken in listOf(charArrayOf('a', '\uD83D'), charArrayOf('\uDD11', 'b'))) {
            assertThrows(IllegalArgumentException::class.java) { KeyMaterial.utf8(broken) }
            assertThrows(IllegalArgumentException::class.java) { KeyMaterial.utf8(Typed(broken)) }
        }
    }

    @Test
    fun keyReplyContentIsCopiedOutAndTheReplyBufferWiped() {
        val frame = byteArrayOf(0, 0, 0, 2, '{'.code.toByte(), '}'.code.toByte(), 7, 8, 9)
        val reply = FileReply(Any(), frame, 6)
        assertEquals(3, reply.size)
        assertArrayEquals(byteArrayOf(7, 8, 9), reply.takeBytes())
        assertTrue(frame.all { it == 0.toByte() })
    }
}
