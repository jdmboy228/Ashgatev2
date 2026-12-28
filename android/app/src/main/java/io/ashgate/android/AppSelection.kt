package io.ashgate.android

/** Installed packages and the user's choices on the Apps screen. */
internal class AppSelection(initial: Set<String>) {
    val chosen = initial.toMutableSet()

    fun addInstalled(pkg: String, loadLabel: () -> String, onError: (Exception) -> Unit): String {
        return try {
            loadLabel()
        } catch (e: Exception) {
            onError(e)
            pkg
        }
    }

    fun toggle(pkg: String) {
        if (!chosen.remove(pkg)) chosen.add(pkg)
    }
}
