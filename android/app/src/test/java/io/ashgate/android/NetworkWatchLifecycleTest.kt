package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for the rules TunnelService.watch()/unwatch() rely on. The actual
 * unregisterNetworkCallback/HandlerThread calls are Android-only and are
 * covered by the emulator smoke run, not here.
 */
class NetworkWatchLifecycleTest {
    @Test
    fun onlyOneRegistrationAtATime() {
        val lifecycle = NetworkWatchLifecycle()
        val token = requireNotNull(lifecycle.begin())
        assertNull("a second attempt must be refused", lifecycle.begin())

        lifecycle.threadStarted()
        lifecycle.registered("callback", "network_callback")

        assertTrue(lifecycle.isRegistered())
        assertNull("a live registration still refuses a second attempt", lifecycle.begin())
        assertTrue(lifecycle.isCurrent(token))
    }

    @Test
    fun endHandsTheCallbackBackExactlyOnce() {
        val lifecycle = NetworkWatchLifecycle()
        lifecycle.begin()
        lifecycle.threadStarted()
        lifecycle.registered("callback", "best_matching")

        val first = requireNotNull(lifecycle.end())
        assertEquals("callback", first.callback)
        assertEquals("best_matching", first.api)
        assertTrue(first.threadStarted)
        assertFalse(lifecycle.isRegistered())

        assertNull("a second stop must not unregister again", lifecycle.end())
    }

    @Test
    fun failedAttemptHasNothingToUnregisterAndCanBeRetried() {
        val lifecycle = NetworkWatchLifecycle()
        val token = requireNotNull(lifecycle.begin())
        lifecycle.threadStarted()

        val ended = requireNotNull(lifecycle.end())
        assertNull("registration never succeeded", ended.callback)
        assertTrue("the started thread still needs stopping", ended.threadStarted)
        assertFalse(lifecycle.isCurrent(token))
        assertNull(lifecycle.end())

        val retry = requireNotNull(lifecycle.begin())
        lifecycle.registered("callback-2", "network_callback")
        assertTrue(lifecycle.isCurrent(retry))
        assertTrue(lifecycle.isRegistered())
    }

    @Test
    fun registrationWithoutBeginIsIgnored() {
        val lifecycle = NetworkWatchLifecycle()
        lifecycle.registered("stale", "network_callback")

        assertFalse("a callback from a dead attempt is never recorded", lifecycle.isRegistered())
        assertNull(lifecycle.end())
    }

    @Test
    fun callbackCannotBeReplacedWhileLive() {
        val lifecycle = NetworkWatchLifecycle()
        lifecycle.begin()
        lifecycle.registered("first", "network_callback")
        lifecycle.registered("second", "network_callback")

        val ended = requireNotNull(lifecycle.end())
        assertEquals("only the first registered callback is unregistered", "first", ended.callback)
    }

    @Test
    fun tokenStopsBeingCurrentAfterEnd() {
        val lifecycle = NetworkWatchLifecycle()
        val token = requireNotNull(lifecycle.begin())

        assertTrue(lifecycle.isCurrent(token))
        assertFalse(lifecycle.isCurrent(Any()))
        assertFalse(lifecycle.isCurrent(null))

        lifecycle.end()
        assertFalse("queued callbacks from the ended attempt are dropped", lifecycle.isCurrent(token))
    }
}
