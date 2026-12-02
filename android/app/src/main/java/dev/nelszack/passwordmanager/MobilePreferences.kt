package dev.nelszack.passwordmanager

internal data class MobilePreference(
    val key: String,
    val title: String,
    val unit: String,
    val help: String,
    val range: LongRange,
)

internal object MobilePreferences {
    /**
     * The preferences with their ranges from the Rust policies that validate them: generator
     * bounds from the shared generator policy, the rest from the mobile settings table.
     */
    fun fields(
        generatorPolicy: org.json.JSONObject,
        mobilePolicy: org.json.JSONObject,
    ): List<MobilePreference> =
        fields.map { field ->
            val bounds =
                when (field.key) {
                    "generator_length" -> generatorPolicy.getJSONObject("length")
                    "passphrase_words" -> generatorPolicy.getJSONObject("words")
                    else -> mobilePolicy.getJSONObject("settings").optJSONObject(field.key)
                } ?: return@map field
            field.copy(range = bounds.getLong("min")..bounds.getLong("max"))
        }

    val fields =
        listOf(
            MobilePreference(
                "unlock_seconds",
                "Lock after inactivity",
                "seconds",
                "Time without activity before the vault locks. 300 seconds is 5 minutes. Turning off the screen locks it at once; leaving the app locks it after the delay below.",
                LongRange.EMPTY, // From the mobile policy; see fields().
            ),
            MobilePreference(
                "leave_lock_seconds",
                "Lock after leaving the app",
                "seconds",
                "How long the vault stays unlocked after you switch to another app, so you can copy a code or password and come back without unlocking again. Zero locks immediately. Turning off the screen always locks at once.",
                LongRange.EMPTY, // From the mobile policy; see fields().
            ),
            MobilePreference(
                "clipboard_seconds",
                "Clear copied secrets after",
                "seconds",
                "How long a copied secret stays on the clipboard before the app clears it. One-time codes can expire sooner. Zero turns copying off, as on the desktop.",
                LongRange.EMPTY, // From the mobile policy; see fields().
            ),
            MobilePreference(
                "history_limit",
                "Previous passwords to keep",
                "passwords per item",
                "Keep this many older passwords for each item. Zero stops keeping old passwords on future changes.",
                LongRange.EMPTY, // From the mobile policy; see fields().
            ),
            MobilePreference(
                "trash_days",
                "Deleted-item retention",
                "days",
                "Used only when you choose Apply configured trash retention in Deleted items. Zero disables age-based purging. Changing this value never deletes items automatically.",
                LongRange.EMPTY, // From the mobile policy; see fields().
            ),
            MobilePreference(
                "generator_length",
                "Generated password length",
                "characters",
                "Number of characters in new passwords. Existing passwords are unchanged.",
                LongRange.EMPTY, // From the generator policy; see fields().
            ),
            MobilePreference(
                "passphrase_words",
                "Generated passphrase length",
                "words",
                "Number of words in new passphrases, separated by your chosen separator, such as a hyphen.",
                LongRange.EMPTY, // From the generator policy; see fields().
            ),
        )

    fun duration(seconds: Long): String {
        val hours = seconds / 3600
        val minutes = (seconds % 3600) / 60
        val rest = seconds % 60
        return listOf(hours to "hour", minutes to "minute", rest to "second")
            .filter { it.first > 0 }
            .joinToString(" ") { (n, unit) -> "$n $unit${if(n==1L) "" else "s"}" }
            .ifEmpty { "0 seconds" }
    }

    fun summary(key: String, value: Long) =
        when (key) {
            "unlock_seconds",
            "clipboard_seconds" -> if (value == 0L) "Copying is off" else duration(value)
            "leave_lock_seconds" ->
                if (value == 0L) "Immediately" else "After ${duration(value)}"
            "history_limit" ->
                if (value == 0L) "History off for future password changes"
                else "$value previous ${if(value==1L) "password" else "passwords"} per item"
            "trash_days" ->
                if (value == 0L) "Age-based purging is off" else "$value days · applied manually"
            "generator_length" -> "$value characters"
            "passphrase_words" -> "$value words"
            else -> value.toString()
        }
}
