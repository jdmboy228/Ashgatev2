package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LogRateLimiterTest {
    @Test
    fun allowsBurstThenSuppressesAndReportsCount() {
        var now = 0L
        val limiter = LogRateLimiter(
            maxPerWindow = 3,
            windowMs = 1000L,
            maxKeys = 16,
            clock = { now },
        )

        assertTrue(limiter.check("k").allowed)
        assertTrue(limiter.check("k").allowed)
        assertTrue(limiter.check("k").allowed)
        repeat(4) { assertFalse(limiter.check("k").allowed) }

        now = 999L
        assertFalse(limiter.check("k").allowed)

        now = 1000L
        val afterWindow = limiter.check("k")
        assertTrue(afterWindow.allowed)
        assertEquals(5, afterWindow.suppressedSinceLast)

        val next = limiter.check("k")
        assertTrue(next.allowed)
        assertEquals(0, next.suppressedSinceLast)
    }

    @Test
    fun keysAreIndependent() {
        var now = 0L
        val limiter = LogRateLimiter(maxPerWindow = 1, windowMs = 1000L, clock = { now })

        assertTrue(limiter.check("a").allowed)
        assertTrue(limiter.check("b").allowed)
        assertFalse(limiter.check("a").allowed)
        assertFalse(limiter.check("b").allowed)
        assertTrue(limiter.check("c").allowed)
    }

    @Test
    fun evictsLeastRecentlySeenKeyBeyondMaxKeys() {
        var now = 0L
        val limiter = LogRateLimiter(
            maxPerWindow = 1,
            windowMs = 1000L,
            maxKeys = 2,
            clock = { now },
        )

        assertTrue(limiter.check("a").allowed)
        assertFalse(limiter.check("a").allowed)
        assertTrue(limiter.check("b").allowed)

        // Adding "c" evicts "a" (the least recently seen), so "a" is fresh again.
        assertTrue(limiter.check("c").allowed)
        assertTrue(limiter.check("a").allowed)
        assertFalse(limiter.check("a").allowed)

        // "b" was evicted by "a", so it too starts over.
        assertTrue(limiter.check("b").allowed)
        assertFalse(limiter.check("b").allowed)
    }

    @Test
    fun expiredKeysAreDroppedBeforeLiveOnes() {
        var now = 0L
        val limiter = LogRateLimiter(
            maxPerWindow = 1,
            windowMs = 100L,
            maxKeys = 2,
            clock = { now },
        )

        assertTrue(limiter.check("old").allowed)
        now = 200L
        assertTrue(limiter.check("live").allowed)
        // "old" expired, so inserting "new" drops it instead of "live".
        assertTrue(limiter.check("new").allowed)
        assertFalse(limiter.check("live").allowed)
        assertFalse(limiter.check("new").allowed)
        assertTrue(limiter.check("old").allowed)
    }
}
