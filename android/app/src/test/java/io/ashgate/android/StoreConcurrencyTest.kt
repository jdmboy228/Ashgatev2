package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class StoreConcurrencyTest {
    private class FakeBackend(
        private val onWriteProfiles: (List<StoreProfile>) -> Unit = {},
        private val onWriteSelected: (String?) -> Unit = {},
        private val onWriteApps: (Set<String>) -> Unit = {},
    ) : StoreBackend {
        val events = Collections.synchronizedList(ArrayList<String>())
        val writeThreadIds = Collections.synchronizedList(ArrayList<Long>())

        @Volatile
        var lastProfiles: List<StoreProfile> = emptyList()

        @Volatile
        var lastSelected: String? = null

        @Volatile
        var lastApps: Set<String> = emptySet()

        override fun writeProfiles(profiles: List<StoreProfile>): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteProfiles(profiles)
            lastProfiles = profiles
            events.add("profiles:" + profiles.joinToString(",") { it.id })
            return true
        }

        override fun writeSelected(id: String?): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteSelected(id)
            lastSelected = id
            events.add("selected:${id ?: "null"}")
            return true
        }

        override fun writeApps(apps: Set<String>): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteApps(apps)
            lastApps = apps
            events.add("apps:" + apps.sorted().joinToString(","))
            return true
        }
    }

    private fun newExecutor(): ExecutorService =
        Executors.newSingleThreadExecutor { r -> Thread(r, "test-store-io") }

    private fun drain(executor: ExecutorService) {
        executor.submit {}.get(5, TimeUnit.SECONDS)
    }

    @Test
    fun readsAndUiWritesDoNotBlockDuringSlowDiskWrite() {
        val executor = newExecutor()
        try {
            val writeStarted = CountDownLatch(1)
            val allowFinish = CountDownLatch(1)
            val backend = FakeBackend(
                onWriteProfiles = {
                    writeStarted.countDown()
                    assertTrue(allowFinish.await(5, TimeUnit.SECONDS))
                },
            )
            val initial = StoreSnapshot(
                profiles = listOf(StoreProfile("p0", """{"id":"p0","name":"Old"}""")),
                selectedId = "p0",
                apps = setOf("com.initial"),
            )
            val writer = StoreWriter(initial, backend, executor, isMainThread = { false })

            val bgDone = CountDownLatch(1)
            val bgThread = thread {
                writer.putAll(listOf(StoreProfile("p1", """{"id":"p1","name":"New"}""")))
                bgDone.countDown()
            }

            assertTrue("slow write did not start in time", writeStarted.await(5, TimeUnit.SECONDS))

            // In-memory reads must return immediately with updated state while disk write is blocked.
            val readElapsedMs = measureMillis {
                assertEquals(2, writer.profiles().size)
                assertEquals("""{"id":"p1","name":"New"}""", writer.find("p1"))
                assertEquals("p0", writer.selectedId())
                assertEquals("""{"id":"p0","name":"Old"}""", writer.selected())
                assertEquals(setOf("com.initial"), writer.apps())

                // UI-thread fire-and-forget writes must also return immediately without waiting on I/O.
                writer.select("p1")
                writer.saveApps(setOf("com.one", "com.two"))
                assertEquals("p1", writer.selectedId())
                assertEquals(setOf("com.one", "com.two"), writer.apps())
            }
            assertTrue("reads/UI writes blocked during slow write (${readElapsedMs}ms)", readElapsedMs < 1000)

            allowFinish.countDown()
            assertTrue(bgDone.await(5, TimeUnit.SECONDS))
            bgThread.join(5000)
            drain(executor)

            assertEquals("p1", backend.lastSelected)
            assertEquals(setOf("com.one", "com.two"), backend.lastApps)
            assertEquals(listOf("p0", "p1"), backend.lastProfiles.map { it.id })
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun rapidSequentialWritesPersistInExactFifoOrder() {
        val executor = newExecutor()
        try {
            val gate = CountDownLatch(1)
            val firstWriteStarted = CountDownLatch(1)
            val backend = FakeBackend(
                onWriteApps = {
                    if (firstWriteStarted.count > 0) {
                        firstWriteStarted.countDown()
                        assertTrue(gate.await(5, TimeUnit.SECONDS))
                    }
                },
            )
            val writer = StoreWriter(StoreSnapshot(), backend, executor, isMainThread = { false })

            // First write holds the IO thread on `gate` while subsequent writes queue up rapidly.
            writer.saveApps(setOf("a"))
            assertTrue(firstWriteStarted.await(5, TimeUnit.SECONDS))

            writer.select("p1")
            writer.saveApps(setOf("a", "b"))
            writer.select("p2")
            writer.saveApps(setOf("c"))

            // Let all queued writes drain.
            gate.countDown()
            drain(executor)

            // Also run putAll after the queue drained and check FIFO ordering across mixed operations.
            writer.putAll(listOf(StoreProfile("p1", """{"id":"p1"}"""), StoreProfile("p2", """{"id":"p2"}""")))
            writer.select("p1")
            writer.saveApps(setOf("c", "d"))
            drain(executor)

            assertEquals(
                listOf(
                    "apps:a",
                    "selected:p1",
                    "apps:a,b",
                    "selected:p2",
                    "apps:c",
                    "profiles:p1,p2",
                    "selected:p1",
                    "apps:c,d",
                ),
                backend.events,
            )
            assertEquals("p1", backend.lastSelected)
            assertEquals(setOf("c", "d"), backend.lastApps)
            assertEquals(listOf("p1", "p2"), backend.lastProfiles.map { it.id })
            assertEquals(writer.selectedId(), backend.lastSelected)
            assertEquals(writer.apps(), backend.lastApps)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun saveAppsAndSelectNeverWriteOnCallingThread() {
        val executor = newExecutor()
        try {
            val backend = FakeBackend()
            val writer = StoreWriter(StoreSnapshot(), backend, executor, isMainThread = { true })
            val callingThreadId = Thread.currentThread().id

            writer.saveApps(setOf("com.example.one"))
            writer.select("profile-1")
            drain(executor)

            assertEquals(2, backend.writeThreadIds.size)
            for (tid in backend.writeThreadIds) {
                assertNotEquals("backend write ran on calling thread", callingThreadId, tid)
            }
            assertEquals(setOf("com.example.one"), backend.lastApps)
            assertEquals("profile-1", backend.lastSelected)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun putAllAndDeleteDoNotBlockMainThreadIfCalledThere() {
        val executor = newExecutor()
        try {
            val writeStarted = CountDownLatch(1)
            val allowFinish = CountDownLatch(1)
            val backend = FakeBackend(
                onWriteProfiles = {
                    writeStarted.countDown()
                    assertTrue(allowFinish.await(5, TimeUnit.SECONDS))
                },
            )
            val writer = StoreWriter(StoreSnapshot(), backend, executor, isMainThread = { true })

            val elapsedMs = measureMillis {
                writer.putAll(listOf(StoreProfile("p1", """{"id":"p1"}""")))
                assertEquals(listOf("""{"id":"p1"}"""), writer.profiles())
                assertEquals("p1", writer.selectedId())
                writer.delete("p1")
                assertEquals(emptyList<String>(), writer.profiles())
                assertNull(writer.selectedId())
            }
            assertTrue("main-thread putAll/delete blocked (${elapsedMs}ms)", elapsedMs < 1000)
            assertTrue(writeStarted.await(5, TimeUnit.SECONDS))
            allowFinish.countDown()
            drain(executor)

            assertEquals(emptyList<StoreProfile>(), backend.lastProfiles)
            assertNull(backend.lastSelected)
        } finally {
            executor.shutdownNow()
        }
    }

    private inline fun measureMillis(block: () -> Unit): Long {
        val start = System.nanoTime()
        block()
        return (System.nanoTime() - start) / 1_000_000L
    }
}
