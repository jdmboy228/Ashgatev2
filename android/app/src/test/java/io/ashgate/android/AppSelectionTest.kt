package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Test

class AppSelectionTest {
    @Test
    fun togglePreservesUnreadableAndNonLauncherSelections() {
        val selection = AppSelection(setOf("example.a", "example.c", "example.hidden"))
        val label = selection.addInstalled("example.a", { error("label unavailable") }) {}
        selection.addInstalled("example.b", { "B" }) {}
        selection.addInstalled("example.c", { "C" }) {}

        selection.toggle("example.b")
        assertEquals(setOf("example.a", "example.b", "example.c", "example.hidden"), selection.chosen)
        assertEquals("example.a", label)

        val reopened = AppSelection(selection.chosen)
        assertEquals("A", reopened.addInstalled("example.a", { "A" }) {})
        assertEquals(setOf("example.a", "example.b", "example.c", "example.hidden"), reopened.chosen)
    }
}
