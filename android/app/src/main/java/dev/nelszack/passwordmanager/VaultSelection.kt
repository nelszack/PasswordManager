package dev.nelszack.passwordmanager

internal const val MAX_BULK_SELECTION = 1000

/** Toggling off remains available at the cap. Reject additions before opening a bulk dialog. */
internal fun toggleVaultSelection(ids: MutableSet<Long>, id: Long): Boolean {
    if (ids.remove(id)) return true
    if (ids.size >= MAX_BULK_SELECTION) return false
    return ids.add(id)
}
