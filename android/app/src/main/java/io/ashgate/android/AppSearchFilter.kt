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
    fun <T> filter(
        items: List<T>,
        query: String,
        label: (T) -> String,
        packageName: (T) -> String,
    ): List<T> {
        val needle = query.trim().lowercase(Locale.ROOT)
        if (needle.isEmpty()) return items
        return items.filter {
            label(it).lowercase(Locale.ROOT).contains(needle) ||
                packageName(it).lowercase(Locale.ROOT).contains(needle)
        }
    }
}
