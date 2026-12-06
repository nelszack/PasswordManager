package dev.nelszack.passwordmanager

internal const val MAX_BULK_SELECTION = 1000

/** Toggling off remains available at the cap. Reject additions before opening a bulk dialog. */
internal fun toggleVaultSelection(ids: MutableSet<Long>, id: Long): Boolean {
    if (ids.remove(id)) return true
    if (ids.size >= MAX_BULK_SELECTION) return false
    return ids.add(id)
}

/**
 * Drops the [checked] IDs that Rust no longer lists as [active] (trashed or deleted since they were
 * selected). IDs toggled while the check ran were not part of it and stay as the user left them.
 */
internal fun dropInactiveSelection(
    ids: MutableSet<Long>,
    checked: Collection<Long>,
    active: Collection<Long>,
) {
    ids.removeAll(checked.toSet() - active.toSet())
}
