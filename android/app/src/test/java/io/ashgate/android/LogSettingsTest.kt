package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Test

class LogSettingsTest {
    @Test
    fun releaseBuildDefaultsToInfo() {
        assertEquals(LogLevel.INFO, LogSettings.defaultLevelForDebuggable(false))
    }

    @Test
    fun debugBuildDefaultsToDebug() {
        assertEquals(LogLevel.DEBUG, LogSettings.defaultLevelForDebuggable(true))
    }
}
