package io.ashgate.android

import java.io.IOException
import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Characterization tests and JVM microbenchmark for [StoreWriter] and
 * [Store]'s crypto-failure classification prior to S1 decomposition.
 */
class StoreCharacterizationTest {

    private class MemoryBackend(
        var failNext: Boolean = false,
        var failAll: Boolean = false,
    ) : StoreBackend {
        val writes = CopyOnWriteArrayList<String>()
        var lastProfiles: List<StoreProfile> = emptyList()
        var lastSelected: String? = null
        var lastApps: Set<String> = emptySet()

        private fun consumeOutcome(): Boolean {
            if (failAll) return false
            if (failNext) {
                failNext = false
                return false
            }
            return true
        }

        override fun writeProfiles(profiles: List<StoreProfile>): Boolean {
            writes.add("profiles:${profiles.size}")
            if (!consumeOutcome()) return false
            lastProfiles = profiles
            return true
        }

        override fun writeProfilesAndSelected(profiles: List<StoreProfile>, selectedId: String?): Boolean {
            writes.add("profiles+sel:${profiles.size}:$selectedId")
            if (!consumeOutcome()) return false
            lastProfiles = profiles
            lastSelected = selectedId
            return true
        }

        override fun writeSelected(id: String?): Boolean {
            writes.add("sel:$id")
            if (!consumeOutcome()) return false
            lastSelected = id
            return true
        }

        override fun writeApps(apps: Set<String>): Boolean {
            writes.add("apps:${apps.size}")
            if (!consumeOutcome()) return false
            lastApps = apps
            return true
        }
    }

    private fun newExecutor() = Executors.newSingleThreadExecutor { r ->
        Thread(r, "store-char-test")
    }

    @Test
    fun bulkUpdatesKeepFirstPositionLastValueAndCommittedCount() {
        val exec = newExecutor()
        try {
            val backend = MemoryBackend()
            val writer = StoreWriter(StoreSnapshot(), backend, exec)
            assertEquals(0, writer.profileCount())
            writer.putAll(listOf(StoreProfile("a", "old"), StoreProfile("b", "second")))
            val result = writer.putAll(
                listOf(
                    StoreProfile("c", "first"), StoreProfile("a", "update"),
                    StoreProfile("d", "fourth"), StoreProfile("a", "final"), StoreProfile("c", "third"),
                ),
                removeDuplicateId = "c",
            )
            assertEquals(2, result.added)
            assertEquals(mapOf("a" to "old"), result.previous)
            assertEquals(4, writer.profileCount())
            assertEquals(listOf("a", "b", "c", "d"), backend.lastProfiles.map { it.id })
            assertEquals(listOf("final", "second", "third", "fourth"), writer.profiles())
            assertEquals("a", writer.selectedId())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun readsHandleEmptyNullAndMissingSelectedId() {
        val exec = newExecutor()
        try {
            val writer = StoreWriter(
                initial = StoreSnapshot(
                    profiles = listOf(StoreProfile("p1", """{"id":"p1","name":"one"}""")),
                    selectedId = "missing-id",
                    apps = setOf("com.example.a"),
                ),
                backend = MemoryBackend(),
                ioExecutor = exec,
            )

            assertNull(writer.find(null))
            assertNull(writer.find("missing-id"))
            assertEquals("""{"id":"p1","name":"one"}""", writer.find("p1"))
            assertEquals("missing-id", writer.selectedId())
            assertNull(writer.selected())
            assertEquals(setOf("com.example.a"), writer.apps())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun putAllEmptyInvokesOnSuccessWithoutTouchingBackend() {
        val exec = newExecutor()
        try {
            val backend = MemoryBackend()
            val writer = StoreWriter(
                initial = StoreSnapshot(
                    profiles = listOf(StoreProfile("p1", """{"id":"p1"}""")),
                    selectedId = "p1",
                ),
                backend = backend,
                ioExecutor = exec,
            )

            val callbackFired = AtomicBoolean(false)
            val res = writer.putAll(emptyList()) {
                callbackFired.set(true)
                assertEquals(0, it.added)
                assertEquals(1, it.total)
                assertNull(it.autoSelectedId)
            }

            assertTrue(callbackFired.get())
            assertEquals(0, res.added)
            assertEquals(1, res.total)
            assertTrue(backend.writes.isEmpty())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun putAllAutoSelectsFirstAndTransfersSelectionOnDuplicateRemoval() {
        val exec = newExecutor()
        try {
            val backend = MemoryBackend()
            val writer = StoreWriter(
                initial = StoreSnapshot(),
                backend = backend,
                ioExecutor = exec,
            )

            val r1 = writer.putAll(
                listOf(
                    StoreProfile("p1", """{"id":"p1","name":"a"}"""),
                    StoreProfile("p2", """{"id":"p2","name":"b"}"""),
                ),
            )
            assertEquals(2, r1.added)
            assertEquals(2, r1.total)
            assertEquals("p1", r1.autoSelectedId)
            assertEquals("p1", writer.selectedId())

            // Select p2, then update p1 while removing duplicate p2 -> selection transfers to p1.
            val prevSel = writer.select("p2")
            assertEquals("p1", prevSel)
            val r2 = writer.putAll(
                incoming = listOf(StoreProfile("p1", """{"id":"p1","name":"a2"}""")),
                removeDuplicateId = "p2",
            )
            assertEquals(0, r2.added)
            assertEquals(1, r2.total)
            assertEquals("p1", r2.autoSelectedId)
            assertEquals("p2", r2.oldSelected)
            assertEquals("p1", writer.selectedId())
            assertEquals(listOf("""{"id":"p1","name":"a2"}"""), writer.profiles())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun deleteNonSelectedSelectedAndLastProfile() {
        val exec = newExecutor()
        try {
            val backend = MemoryBackend()
            val writer = StoreWriter(
                initial = StoreSnapshot(
                    profiles = listOf(
                        StoreProfile("p1", """{"id":"p1"}"""),
                        StoreProfile("p2", """{"id":"p2"}"""),
                        StoreProfile("p3", """{"id":"p3"}"""),
                    ),
                    selectedId = "p2",
                ),
                backend = backend,
                ioExecutor = exec,
            )

            val d1 = writer.delete("p3")
            assertFalse(d1.selectionChanged)
            assertEquals("p2", d1.oldSelected)
            assertEquals("p2", d1.newSelected)
            assertEquals(2, d1.total)

            val d2 = writer.delete("p2")
            assertTrue(d2.selectionChanged)
            assertEquals("p2", d2.oldSelected)
            assertEquals("p1", d2.newSelected)
            assertEquals(1, d2.total)

            val d3 = writer.delete("p1")
            assertTrue(d3.selectionChanged)
            assertEquals("p1", d3.oldSelected)
            assertNull(d3.newSelected)
            assertEquals(0, d3.total)
            assertNull(writer.selected())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun saveAppsTakesDefensiveCopyAndReturnsOldCount() {
        val exec = newExecutor()
        try {
            val backend = MemoryBackend()
            val writer = StoreWriter(
                initial = StoreSnapshot(apps = setOf("com.example.one")),
                backend = backend,
                ioExecutor = exec,
            )

            val mutable = linkedSetOf("com.example.two", "com.example.three")
            val oldCount = writer.saveApps(mutable)
            mutable.add("com.example.mutated")

            assertEquals(1, oldCount)
            assertEquals(setOf("com.example.two", "com.example.three"), writer.apps())
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun appDeltasSurviveRecreationAndRebaseAfterFailedWrites() {
        for (failFirst in listOf(false, true)) {
            val exec = newExecutor()
            val release = CountDownLatch(1)
            try {
                exec.submit { release.await(5, TimeUnit.SECONDS) }
                val initial = setOf("hidden", "removed")
                val backend = MemoryBackend(failNext = failFirst)
                val writer = StoreWriter(StoreSnapshot(apps = initial), backend, exec)
                assertEquals(initial + "first", writer.toggleApp("first"))
                assertEquals(initial, writer.confirmed().apps)
                // A recreated activity sees the queued change before disk catches up.
                assertEquals(initial + "first", writer.apps())
                assertEquals(initial + "first" + "second", writer.toggleApp("second"))
                assertEquals(setOf("hidden", "first", "second"), writer.removeApp("removed"))
                release.countDown()
                exec.submit {}.get(5, TimeUnit.SECONDS)
                val expected = if (failFirst) setOf("hidden", "second") else setOf("hidden", "first", "second")
                assertEquals(expected, writer.apps())
                assertEquals(expected, writer.confirmed().apps)
                assertEquals(expected, backend.lastApps)
            } finally {
                release.countDown()
                exec.shutdownNow()
            }
        }
    }

    @Test
    fun cryptoFileFailureRequiresSpecificEvidence() {
        fun classify(t: Throwable?): Boolean = EncryptedStoreOpener.isCryptoFileFailure(t)

        assertFalse(classify(null))
        assertFalse(classify(IOException("disk busy")))
        assertFalse(classify(IllegalStateException("transient")))
        assertFalse(classify(GeneralSecurityException("decryption failed")))
        assertFalse(classify(SecurityException("keystore denied")))
        assertFalse(classify(RuntimeException("outer", GeneralSecurityException("inner"))))
        assertFalse(classify(java.security.UnrecoverableKeyException()))
        class FakeInvalidProtocolBufferException : RuntimeException()
        assertFalse(classify(FakeInvalidProtocolBufferException()))
        assertTrue(classify(AEADBadTagException()))
        assertTrue(classify(SecurityException("wrapped", AEADBadTagException())))

        // Deep chain beyond 16 hops must terminate and return false.
        var deep: Throwable = AEADBadTagException("too deep")
        repeat(20) { deep = RuntimeException("level-$it", deep) }
        assertFalse(classify(deep))
    }

    @Test
    fun finalRetryMustIndependentlyConfirmLossBeforeWiping() {
        var wipes = 0
        fun retry(error: Exception?): String = EncryptedStoreOpener.finalAttempt(
            open = { if (error != null) throw error else "opened" },
            confirmed = { EncryptedStoreOpener.isCryptoFileFailure(it) },
            wipe = { wipes++; "wiped" },
        )
        assertEquals("opened", retry(null))
        assertTrue(runCatching { retry(SecurityException("busy")) }.exceptionOrNull() is Store.Unavailable)
        assertEquals(0, wipes)
        assertEquals("wiped", retry(AEADBadTagException()))
        assertEquals(1, wipes)
    }

    @Test
    fun benchmarkStoreWriterReadAndWriteThroughput() {
        val exec = newExecutor()
        try {
            val initialProfiles = (1..10).map { i ->
                StoreProfile("prof-$i", """{"id":"prof-$i","name":"Node $i","kind":"vless"}""")
            }
            val backend = MemoryBackend()
            val writer = StoreWriter(
                initial = StoreSnapshot(
                    profiles = initialProfiles,
                    selectedId = "prof-1",
                    apps = setOf("com.example.one", "com.example.two"),
                ),
                backend = backend,
                ioExecutor = exec,
            )

            // Warmup
            repeat(2_000) {
                writer.selected()
                writer.profiles()
            }
            repeat(200) { i ->
                writer.putAll(listOf(StoreProfile("prof-1", """{"id":"prof-1","name":"Node $i"}""")))
            }

            val readIters = 20_000
            val readStart = System.nanoTime()
            var checksum = 0
            repeat(readIters) {
                checksum += writer.selected()?.length ?: 0
                checksum += writer.profiles().size
            }
            val readNs = System.nanoTime() - readStart
            assertTrue(checksum > 0)

            val writeIters = 1_000
            val writeStart = System.nanoTime()
            repeat(writeIters) { i ->
                writer.putAll(listOf(StoreProfile("prof-1", """{"id":"prof-1","name":"Node $i"}""")))
            }
            val writeNs = System.nanoTime() - writeStart

            val readNsPerOp = readNs / readIters
            val writeNsPerOp = writeNs / writeIters
            println("[BENCH] StoreWriter reads=${readNsPerOp}ns/op (${readIters} iters) writes=${writeNsPerOp}ns/op (${writeIters} iters)")
        } finally {
            exec.shutdownNow()
        }
    }
}
