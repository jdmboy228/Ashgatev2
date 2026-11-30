package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Test

/** `onTrimMemory` severity: routine trims are INFO, pressure is ERROR. */
class MemoryTrimTest {
    @Test
    fun hiddenAndRoutineTrimsAreInfo() {
        assertEquals(LogLevel.INFO, MemoryTrim.levelFor(MemoryTrim.UI_HIDDEN))
        assertEquals(LogLevel.INFO, MemoryTrim.levelFor(MemoryTrim.RUNNING_MODERATE))
        assertEquals(LogLevel.INFO, MemoryTrim.levelFor(MemoryTrim.BACKGROUND))
        assertEquals(LogEvents.SYS_MEMORY_TRIM, MemoryTrim.eventFor(MemoryTrim.UI_HIDDEN))
    }

    @Test
    fun criticalPressureIsError() {
        assertEquals(LogLevel.ERROR, MemoryTrim.levelFor(MemoryTrim.RUNNING_CRITICAL))
        assertEquals(LogLevel.ERROR, MemoryTrim.levelFor(MemoryTrim.COMPLETE))
        assertEquals(LogEvents.SYS_MEMORY_LOW, MemoryTrim.eventFor(MemoryTrim.COMPLETE))
    }

    @Test
    fun otherNonCriticalLevelsAreWarn() {
        assertEquals(LogLevel.WARN, MemoryTrim.levelFor(MemoryTrim.RUNNING_LOW))
        assertEquals(LogLevel.WARN, MemoryTrim.levelFor(MemoryTrim.MODERATE))
        assertEquals(LogLevel.WARN, MemoryTrim.levelFor(-1))
        assertEquals(LogEvents.SYS_MEMORY_TRIM, MemoryTrim.eventFor(MemoryTrim.MODERATE))
    }
}
