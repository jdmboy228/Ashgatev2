package io.ashgate.android

import java.util.Locale

/**
 * The Apps screen search: keeps the items whose display name or package name
 * contains the trimmed query, ignoring case. A blank query keeps every item in
 * its original order.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
object AppSearchFilter {
    fun normalize(query: String): String = query.trim().lowercase(Locale.ROOT)

    class Keys(label: String, pkg: String) {
        val labelLower = label.lowercase(Locale.ROOT)
        val pkgLower = pkg.lowercase(Locale.ROOT)
    }

    fun <T> filter(items: List<T>, needle: String, keys: (T) -> Keys): List<T> {
        if (needle.isEmpty()) return items
        return items.filter {
            val key = keys(it)
            key.labelLower.contains(needle) || key.pkgLower.contains(needle)
        }
    }
}
