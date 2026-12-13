package io.ashgate.android

/** Installed packages and the user's choices on the Apps screen. */
internal class AppSelection(initial: Set<String>) {
    val chosen = initial.toMutableSet()
    private val installed = HashSet<String>()

    fun addInstalled(pkg: String, loadLabel: () -> String, onError: (Exception) -> Unit): String {
        installed.add(pkg)
        return try {
            loadLabel()
        } catch (e: Exception) {
            onError(e)
            pkg
        }
    }

    fun toggle(pkg: String) {
        chosen.retainAll(installed)
        if (!chosen.remove(pkg)) chosen.add(pkg)
    }
}
