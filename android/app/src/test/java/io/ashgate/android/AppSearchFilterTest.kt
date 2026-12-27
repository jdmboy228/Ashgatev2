package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class AppSearchFilterTest {
    private data class Item(val label: String, val pkg: String) {
        val keys = AppSearchFilter.Keys(label, pkg)
    }

    private val items = listOf(
        Item("Discord", "com.discord"),
        Item("Телеграм", "org.telegram.messenger"),
        Item("YouTube", "com.google.android.youtube"),
    )

    private fun filter(query: String) =
        AppSearchFilter.filter(items, AppSearchFilter.normalize(query)) { it.keys }

    @Test
    fun equivalentQueriesUseTheSameNeedleAndNormalizedPackage() {
        assertEquals(AppSearchFilter.normalize("  ExAMPLE  "), AppSearchFilter.normalize("example"))
        val item = Item("Other", "Com.Example")
        assertEquals("other", item.keys.labelLower)
        assertEquals(listOf(item), AppSearchFilter.filter(listOf(item), "example") { it.keys })
    }

    @Test
    fun emptyQueryKeepsEverything() {
        assertEquals(items, filter(""))
        assertEquals(items, filter("   "))
    }

    @Test
    fun blankQueryReturnsTheSameList() {
        assertSame(items, filter(" "))
    }

    @Test
    fun matchesByAppNameIgnoringCase() {
        assertEquals(listOf(items[0]), filter("disc"))
        assertEquals(listOf(items[2]), filter("YOUTUBE"))
    }

    @Test
    fun matchesCyrillicNameIgnoringCase() {
        assertEquals(listOf(items[1]), filter("телег"))
        assertEquals(listOf(items[1]), filter("ТЕЛЕГРАМ"))
    }

    @Test
    fun matchesByPackageName() {
        assertEquals(listOf(items[0]), filter("com.discord"))
        assertEquals(listOf(items[1]), filter("telegram.messenger"))
    }

    @Test
    fun nonMatchingQueryFindsNothing() {
        assertEquals(emptyList<Item>(), filter("нет такого"))
    }

    @Test
    fun queryIsTrimmed() {
        assertEquals(listOf(items[2]), filter("  youtube  "))
    }

    @Test
    fun preservesTheOriginalOrder() {
        // «Discord» (label and «com.discord») and «YouTube» («com.google…») both match,
        // «Телеграм» ("org.telegram…" has no «c»).
        assertEquals(listOf(items[0], items[2]), filter("c"))
    }
}
