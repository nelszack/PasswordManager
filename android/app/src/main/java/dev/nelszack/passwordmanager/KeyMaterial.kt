package dev.nelszack.passwordmanager

import android.text.Editable
import android.text.GetChars
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction

/**
 * Typed passwords as key material. A password goes from its field to Rust as UTF-8 bytes (see
 * [Vault.requestWithKey]) without ever becoming a String, which could not be wiped. Every array
 * made on the way is wiped; the caller wipes the bytes returned.
 */
object KeyMaterial {
    /** The UTF-8 bytes of [text], copied without making a String. */
    fun utf8(text: CharSequence): ByteArray {
        val chars = CharArray(text.length)
        try {
            if (text is GetChars) text.getChars(0, chars.size, chars, 0)
            else for (index in chars.indices) chars[index] = text[index]
            return utf8(chars)
        } finally {
            chars.fill('\u0000')
        }
    }

    /** The UTF-8 bytes of [chars]; an unpaired surrogate is refused rather than replaced. */
    fun utf8(chars: CharArray): ByteArray {
        val encoder =
            Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        // One UTF-16 unit never needs more than three UTF-8 bytes (a pair needs four for two).
        val buffer = ByteBuffer.allocate(chars.size * 3)
        try {
            val input = CharBuffer.wrap(chars)
            val result = encoder.encode(input, buffer, true)
            require(!result.isError && !encoder.flush(buffer).isError) {
                "The password contains a character that cannot be used"
            }
            return buffer.array().copyOf(buffer.position())
        } finally {
            buffer.array().fill(0)
        }
    }

    /** Reads [field] as UTF-8 bytes and wipes it. */
    fun take(field: android.widget.EditText): ByteArray =
        try {
            utf8(field.text)
        } finally {
            wipe(field.text)
        }

    /**
     * Clears [text], first overwriting it in place: an Editable keeps its characters in a gap
     * buffer that clearing alone leaves behind, and a same-length replacement writes over them.
     * Secret fields keep no undo history ([MobileUi.secretInput]), so neither the typing nor this
     * overwrite leaves String copies there. Copies the keyboard or the system made are out of
     * reach.
     */
    fun wipe(text: Editable?) {
        if (text.isNullOrEmpty()) return
        text.replace(0, text.length, CharBuffer.wrap(CharArray(text.length)))
        text.clear()
    }
}
