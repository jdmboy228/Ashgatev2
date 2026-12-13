package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class StoreConcurrencyTest {
    private class FakeBackend(
        private val onWriteProfiles: (List<StoreProfile>) -> Unit = {},
        private val onWriteSelected: (String?) -> Unit = {},
        private val onWriteApps: (Set<String>) -> Unit = {},
        private val writeProfilesOk: (List<StoreProfile>) -> Boolean = { true },
        private val writeSelectedOk: (String?) -> Boolean = { true },
        private val writeAppsOk: (Set<String>) -> Boolean = { true },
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
            if (!writeProfilesOk(profiles)) {
                events.add("profiles_failed:" + profiles.joinToString(",") { it.id })
                return false
            }
            lastProfiles = profiles
            events.add("profiles:" + profiles.joinToString(",") { it.id })
            return true
        }

        override fun writeProfilesAndSelected(profiles: List<StoreProfile>, selectedId: String?): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteProfiles(profiles)
            onWriteSelected(selectedId)
            if (!writeProfilesOk(profiles) || !writeSelectedOk(selectedId)) {
                events.add("profiles+selected_failed:" + profiles.joinToString(",") { it.id } + ":" + (selectedId ?: "null"))
                return false
            }
            lastProfiles = profiles
            lastSelected = selectedId
            events.add("profiles+selected:" + profiles.joinToString(",") { it.id } + ":" + (selectedId ?: "null"))
            return true
        }

        override fun writeSelected(id: String?): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteSelected(id)
            if (!writeSelectedOk(id)) {
                events.add("selected_failed:${id ?: "null"}")
                return false
            }
            lastSelected = id
            events.add("selected:${id ?: "null"}")
            return true
        }

        override fun writeApps(apps: Set<String>): Boolean {
            writeThreadIds.add(Thread.currentThread().id)
            onWriteApps(apps)
            if (!writeAppsOk(apps)) {
                events.add("apps_failed:" + apps.sorted().joinToString(","))
                return false
            }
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
    fun deletionUsesSelectionCommittedAheadOfItInTheQueue() {
        for (selectionSucceeds in listOf(true, false)) {
            val executor = newExecutor()
            val release = CountDownLatch(1)
            try {
                val started = CountDownLatch(1)
                val backend = FakeBackend(writeSelectedOk = { id ->
                    if (id == "b") {
                        started.countDown()
                        assertTrue(release.await(5, TimeUnit.SECONDS))
                        selectionSucceeds
                    } else true
                })
                val initial = StoreSnapshot(listOf(StoreProfile("a", "{}"), StoreProfile("b", "{}")), "a")
                val writer = StoreWriter(initial, backend, executor)
                writer.select("b")
                assertTrue(started.await(5, TimeUnit.SECONDS))
                assertEquals("a", writer.confirmed().selectedId)
                val deletion = java.util.concurrent.FutureTask { writer.delete("b") }
                thread { deletion.run() }
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (writer.find("b") != null && System.nanoTime() < deadline) Thread.yield()
                assertNull(writer.find("b"))
                release.countDown()
                val result = deletion.get(5, TimeUnit.SECONDS)
                assertEquals(selectionSucceeds, result.selectionChanged)
                assertEquals("a", writer.confirmed().selectedId)
            } finally {
                release.countDown()
                executor.shutdownNow()
            }
        }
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
                assertEquals(initial, writer.confirmed())
            }
            assertTrue("reads/UI writes blocked during slow write (${readElapsedMs}ms)", readElapsedMs < 1000)

            allowFinish.countDown()
            assertTrue(bgDone.await(5, TimeUnit.SECONDS))
            bgThread.join(5000)
            drain(executor)

            assertEquals("p1", backend.lastSelected)
            assertEquals(setOf("com.one", "com.two"), backend.lastApps)
            assertEquals(listOf("p0", "p1"), backend.lastProfiles.map { it.id })
            assertEquals(StoreSnapshot(backend.lastProfiles, backend.lastSelected, backend.lastApps), writer.confirmed())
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

    @Test
    fun putAllCommitFalseThrowsRevertsSnapshotAndAllowsRetry() {
        val executor = newExecutor()
        try {
            val attempts = AtomicInteger(0)
            val backend = FakeBackend(
                writeProfilesOk = { attempts.incrementAndGet() > 1 },
            )
            val initial = StoreSnapshot(
                profiles = listOf(StoreProfile("p0", """{"id":"p0","name":"Old"}""")),
                selectedId = "p0",
            )
            val writer = StoreWriter(initial, backend, executor, isMainThread = { false })

            try {
                writer.putAll(listOf(StoreProfile("p1", """{"id":"p1","name":"New"}""")))
                fail("expected putAll to fail when commit returns false")
            } catch (_: Exception) {
                // Expected.
            }

            // Failed edit must not remain in the snapshot.
            assertEquals(listOf("""{"id":"p0","name":"Old"}"""), writer.profiles())
            assertNull(writer.find("p1"))
            assertEquals("p0", writer.selectedId())

            // Retry succeeds once commit returns true.
            val res = writer.putAll(listOf(StoreProfile("p1", """{"id":"p1","name":"New"}""")))
            assertEquals(1, res.added)
            assertEquals(2, res.total)
            assertEquals(listOf("p0", "p1"), backend.lastProfiles.map { it.id })
            assertEquals("""{"id":"p1","name":"New"}""", writer.find("p1"))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun putAllExceptionRevertsSnapshotAndAutoSelection() {
        val executor = newExecutor()
        try {
            val failOnce = AtomicBoolean(true)
            val backend = FakeBackend(
                onWriteProfiles = {
                    if (failOnce.compareAndSet(true, false)) {
                        throw IllegalStateException("disk error")
                    }
                },
            )
            val writer = StoreWriter(StoreSnapshot(), backend, executor, isMainThread = { false })

            try {
                writer.putAll(listOf(StoreProfile("p1", """{"id":"p1","name":"First"}""")))
                fail("expected putAll to rethrow backend exception")
            } catch (_: Exception) {
                // Expected.
            }

            // Neither profile nor auto-selected id may remain after failure.
            assertEquals(emptyList<String>(), writer.profiles())
            assertNull(writer.selectedId())

            // Retry succeeds.
            val res = writer.putAll(listOf(StoreProfile("p1", """{"id":"p1","name":"First"}""")))
            assertEquals("p1", res.autoSelectedId)
            assertEquals(listOf("""{"id":"p1","name":"First"}"""), writer.profiles())
            assertEquals("p1", writer.selectedId())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun deleteCommitFalseAndExceptionRevertSnapshotAndAllowRetry() {
        val executor = newExecutor()
        try {
            val attempts = AtomicInteger(0)
            val backend = FakeBackend(
                onWriteProfiles = {
                    val n = attempts.incrementAndGet()
                    if (n == 2) throw RuntimeException("keystore error")
                },
                writeProfilesOk = {
                    attempts.get() >= 3
                },
            )
            val initial = StoreSnapshot(
                profiles = listOf(
                    StoreProfile("p0", """{"id":"p0","name":"Zero"}"""),
                    StoreProfile("p1", """{"id":"p1","name":"One"}"""),
                ),
                selectedId = "p0",
            )
            val writer = StoreWriter(initial, backend, executor, isMainThread = { false })

            // Attempt 1: commit returns false.
            try {
                writer.delete("p0")
                fail("expected delete to fail when commit returns false")
            } catch (_: Exception) {
                // Expected.
            }
            assertEquals(2, writer.profiles().size)
            assertEquals("p0", writer.selectedId())

            // Attempt 2: backend throws exception.
            try {
                writer.delete("p0")
                fail("expected delete to fail when backend throws")
            } catch (_: Exception) {
                // Expected.
            }
            assertEquals(2, writer.profiles().size)
            assertEquals("p0", writer.selectedId())

            // Attempt 3: retry succeeds.
            val res = writer.delete("p0")
            assertEquals(1, res.total)
            assertEquals("p0", res.oldSelected)
            assertEquals("p1", res.newSelected)
            assertTrue(res.selectionChanged)
            assertEquals(listOf("""{"id":"p1","name":"One"}"""), writer.profiles())
            assertEquals("p1", writer.selectedId())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun failedEditDoesNotStayInSnapshotOrClobberNewerEdit() {
        val executor = newExecutor()
        try {
            val firstStarted = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val firstCall = AtomicBoolean(true)
            val backend = FakeBackend(
                onWriteProfiles = {
                    if (firstCall.compareAndSet(true, false)) {
                        firstStarted.countDown()
                        assertTrue(releaseFirst.await(5, TimeUnit.SECONDS))
                    }
                },
                writeProfilesOk = { profiles ->
                    // Fail only the write containing p1_bad.
                    profiles.none { it.id == "p1_bad" }
                },
            )
            val initial = StoreSnapshot(
                profiles = listOf(StoreProfile("p0", """{"id":"p0","name":"Old"}""")),
                selectedId = "p0",
            )
            val writer = StoreWriter(initial, backend, executor, isMainThread = { false })

            val firstErr = AtomicReference<Throwable?>()
            val firstDone = CountDownLatch(1)
            val t1 = thread {
                try {
                    writer.putAll(listOf(StoreProfile("p1_bad", """{"id":"p1_bad","name":"Bad"}""")))
                } catch (t: Throwable) {
                    firstErr.set(t)
                } finally {
                    firstDone.countDown()
                }
            }
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))

            // Queue a newer edit while the first write is still in flight.
            val secondErr = AtomicReference<Throwable?>()
            val secondDone = CountDownLatch(1)
            val t2 = thread {
                try {
                    writer.putAll(listOf(StoreProfile("p2_good", """{"id":"p2_good","name":"Good"}""")))
                } catch (t: Throwable) {
                    secondErr.set(t)
                } finally {
                    secondDone.countDown()
                }
            }

            // Wait until p2_good is visible in the optimistic snapshot before failing p1_bad.
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (writer.find("p2_good") == null && System.nanoTime() < deadline) {
                Thread.sleep(5)
            }
            assertEquals("""{"id":"p2_good","name":"Good"}""", writer.find("p2_good"))

            releaseFirst.countDown()
            assertTrue(firstDone.await(5, TimeUnit.SECONDS))
            assertTrue(secondDone.await(5, TimeUnit.SECONDS))
            t1.join(5000)
            t2.join(5000)

            assertTrue("expected first putAll to fail", firstErr.get() != null)
            assertNull("expected second putAll to succeed, got ${secondErr.get()}", secondErr.get())

            // Snapshot and persisted state must contain p0 and p2_good, never p1_bad.
            assertNull(writer.find("p1_bad"))
            assertEquals("""{"id":"p2_good","name":"Good"}""", writer.find("p2_good"))
            assertEquals(listOf("p0", "p2_good"), backend.lastProfiles.map { it.id })
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun failedDeleteDoesNotClobberNewerEditOrSelection() {
        val executor = newExecutor()
        try {
            val deleteStarted = CountDownLatch(1)
            val releaseDelete = CountDownLatch(1)
            val firstCall = AtomicBoolean(true)
            val backend = FakeBackend(
                onWriteProfiles = {
                    if (firstCall.compareAndSet(true, false)) {
                        deleteStarted.countDown()
                        assertTrue(releaseDelete.await(5, TimeUnit.SECONDS))
                    }
                },
                writeProfilesOk = { profiles ->
                    // Fail only the delete that removes p0.
                    profiles.any { it.id == "p0" }
                },
            )
            val initial = StoreSnapshot(
                profiles = listOf(
                    StoreProfile("p0", """{"id":"p0","name":"Zero"}"""),
                    StoreProfile("p1", """{"id":"p1","name":"One"}"""),
                ),
                selectedId = "p0",
            )
            val writer = StoreWriter(initial, backend, executor, isMainThread = { false })

            val delErr = AtomicReference<Throwable?>()
            val delDone = CountDownLatch(1)
            val tDel = thread {
                try {
                    writer.delete("p0")
                } catch (t: Throwable) {
                    delErr.set(t)
                } finally {
                    delDone.countDown()
                }
            }
            assertTrue(deleteStarted.await(5, TimeUnit.SECONDS))

            // Queue newer selection and newer profile while delete is blocked.
            writer.select("p1")
            val addDone = CountDownLatch(1)
            val addErr = AtomicReference<Throwable?>()
            val tAdd = thread {
                try {
                    writer.putAll(listOf(StoreProfile("p2", """{"id":"p2","name":"Two"}""")))
                } catch (t: Throwable) {
                    addErr.set(t)
                } finally {
                    addDone.countDown()
                }
            }

            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (writer.find("p2") == null && System.nanoTime() < deadline) {
                Thread.sleep(5)
            }
            releaseDelete.countDown()

            assertTrue(delDone.await(5, TimeUnit.SECONDS))
            assertTrue(addDone.await(5, TimeUnit.SECONDS))
            tDel.join(5000)
            tAdd.join(5000)
            drain(executor)

            assertTrue("expected delete to fail", delErr.get() != null)
            assertNull("expected newer putAll to succeed, got ${addErr.get()}", addErr.get())
            assertEquals(listOf("p0", "p1", "p2"), backend.lastProfiles.map { it.id })
            assertEquals("p1", writer.selectedId())
            assertEquals("p1", backend.lastSelected)
            assertEquals("""{"id":"p0","name":"Zero"}""", writer.find("p0"))
            assertEquals("""{"id":"p2","name":"Two"}""", writer.find("p2"))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun asyncSelectAndSaveAppsReportCommitFalseAndRevertWithoutClobberingNewer() {
        val executor = newExecutor()
        try {
            val asyncErrors = Collections.synchronizedList(ArrayList<Throwable>())
            val failSelGate = CountDownLatch(1)
            val releaseSelGate = CountDownLatch(1)
            val backend = FakeBackend(
                onWriteSelected = { id ->
                    if (id == "p1") {
                        failSelGate.countDown()
                        assertTrue(releaseSelGate.await(5, TimeUnit.SECONDS))
                    }
                },
                writeSelectedOk = { id -> id != "p1" && id != "p_bad" },
                writeAppsOk = { apps -> "com.bad" !in apps },
            )
            val initial = StoreSnapshot(
                profiles = listOf(
                    StoreProfile("p0", """{"id":"p0"}"""),
                    StoreProfile("p1", """{"id":"p1"}"""),
                    StoreProfile("p2", """{"id":"p2"}"""),
                ),
                selectedId = "p0",
                apps = setOf("com.initial"),
            )
            val writer = StoreWriter(
                initial = initial,
                backend = backend,
                ioExecutor = executor,
                isMainThread = { true },
                onAsyncWriteError = { asyncErrors.add(it) },
            )

            // Single failing select reverts to p0 and reports error.
            writer.select("p_bad")
            drain(executor)
            assertEquals("p0", writer.selectedId())
            assertEquals(1, asyncErrors.size)

            // Single failing saveApps reverts to initial apps and reports error.
            writer.saveApps(setOf("com.bad"))
            drain(executor)
            assertEquals(setOf("com.initial"), writer.apps())
            assertEquals(2, asyncErrors.size)

            // Failing select(p1) must not clobber newer select(p2).
            writer.select("p1")
            assertTrue(failSelGate.await(5, TimeUnit.SECONDS))
            writer.select("p2")
            releaseSelGate.countDown()
            drain(executor)

            assertEquals(3, asyncErrors.size)
            assertEquals("p2", writer.selectedId())
            assertEquals("p2", backend.lastSelected)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun putAllAutoSelectAndDeleteSelectedPersistInSingleOperation() {
        val executor = newExecutor()
        try {
            val backend = FakeBackend()
            val writer = StoreWriter(StoreSnapshot(), backend, executor, isMainThread = { false })

            writer.putAll(listOf(StoreProfile("p1", """{"id":"p1"}""")))
            assertEquals(
                "auto-select putAll must persist list and selection in a single backend operation",
                1,
                backend.events.size,
            )

            writer.delete("p1")
            assertEquals(
                "deleting selected profile must persist list and selection in a single backend operation",
                2,
                backend.events.size,
            )
            assertEquals(emptyList<StoreProfile>(), backend.lastProfiles)
            assertNull(backend.lastSelected)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun successCallbacksFireOnlyAfterCommitTrueAndNeverOnFailure() {
        val executor = newExecutor()
        try {
            val gate = CountDownLatch(1)
            val writeStarted = CountDownLatch(1)
            val failMode = AtomicReference("none")
            val backend = FakeBackend(
                onWriteSelected = {
                    if (writeStarted.count > 0) {
                        writeStarted.countDown()
                        assertTrue(gate.await(5, TimeUnit.SECONDS))
                    }
                    if (failMode.get() == "throw") throw RuntimeException("select boom")
                },
                writeSelectedOk = { failMode.get() != "false" },
                onWriteApps = {
                    if (failMode.get() == "throw") throw RuntimeException("apps boom")
                },
                writeAppsOk = { failMode.get() != "false" },
                onWriteProfiles = {
                    if (failMode.get() == "throw") throw RuntimeException("profiles boom")
                },
                writeProfilesOk = { failMode.get() != "false" },
            )
            val initial = StoreSnapshot(
                profiles = listOf(StoreProfile("p0", """{"id":"p0"}"""), StoreProfile("p1", """{"id":"p1"}""")),
                selectedId = "p0",
                apps = setOf("com.a"),
            )
            val asyncErrors = Collections.synchronizedList(ArrayList<Throwable>())
            val writer = StoreWriter(
                initial = initial,
                backend = backend,
                ioExecutor = executor,
                isMainThread = { false },
                onAsyncWriteError = { asyncErrors.add(it) },
            )

            // 1. select() must not report success until commit() actually returns true.
            val selectOk = AtomicReference<Boolean?>()
            val selectDone = CountDownLatch(1)
            writer.select("p1") { ok, old, err ->
                assertEquals("p0", old)
                assertNull(err)
                selectOk.set(ok)
                selectDone.countDown()
            }
            assertTrue(writeStarted.await(5, TimeUnit.SECONDS))
            assertNull("select reported success before commit finished", selectOk.get())
            gate.countDown()
            assertTrue(selectDone.await(5, TimeUnit.SECONDS))
            assertEquals(true, selectOk.get())

            // 2. select() reports false + error on commit()==false and on exception.
            failMode.set("false")
            val selFalseDone = CountDownLatch(1)
            val selFalseRes = AtomicReference<Pair<Boolean, Throwable?>>()
            writer.select("p0") { ok, _, err ->
                selFalseRes.set(ok to err)
                selFalseDone.countDown()
            }
            assertTrue(selFalseDone.await(5, TimeUnit.SECONDS))
            assertFalse(selFalseRes.get().first)
            assertTrue(selFalseRes.get().second is StoreWriteException)
            assertEquals("p1", writer.selectedId())

            failMode.set("throw")
            val selThrowDone = CountDownLatch(1)
            val selThrowRes = AtomicReference<Pair<Boolean, Throwable?>>()
            writer.select("p0") { ok, _, err ->
                selThrowRes.set(ok to err)
                selThrowDone.countDown()
            }
            assertTrue(selThrowDone.await(5, TimeUnit.SECONDS))
            assertFalse(selThrowRes.get().first)
            assertEquals("select boom", selThrowRes.get().second?.message)
            assertEquals("p1", writer.selectedId())

            // 3. saveApps() reports false + error on commit()==false and on exception, then succeeds on retry.
            failMode.set("false")
            val appsFalseDone = CountDownLatch(1)
            val appsFalseOk = AtomicReference<Boolean?>()
            writer.saveApps(setOf("com.a", "com.b")) { ok, _, err ->
                assertTrue(err is StoreWriteException)
                appsFalseOk.set(ok)
                appsFalseDone.countDown()
            }
            assertTrue(appsFalseDone.await(5, TimeUnit.SECONDS))
            assertEquals(false, appsFalseOk.get())
            assertEquals(setOf("com.a"), writer.apps())

            failMode.set("throw")
            val appsThrowDone = CountDownLatch(1)
            val appsThrowOk = AtomicReference<Boolean?>()
            writer.saveApps(setOf("com.a", "com.b")) { ok, _, err ->
                assertEquals("apps boom", err?.message)
                appsThrowOk.set(ok)
                appsThrowDone.countDown()
            }
            assertTrue(appsThrowDone.await(5, TimeUnit.SECONDS))
            assertEquals(false, appsThrowOk.get())
            assertEquals(setOf("com.a"), writer.apps())

            failMode.set("none")
            val appsRetryDone = CountDownLatch(1)
            val appsRetryOk = AtomicReference<Boolean?>()
            writer.saveApps(setOf("com.a", "com.b")) { ok, oldCount, err ->
                assertEquals(1, oldCount)
                assertNull(err)
                appsRetryOk.set(ok)
                appsRetryDone.countDown()
            }
            assertTrue(appsRetryDone.await(5, TimeUnit.SECONDS))
            assertEquals(true, appsRetryOk.get())
            assertEquals(setOf("com.a", "com.b"), writer.apps())

            // 4. putAll() and delete() never invoke onSuccess on failure, only after commit()==true.
            val putCallbacks = AtomicInteger(0)
            val delCallbacks = AtomicInteger(0)
            failMode.set("false")
            try {
                writer.putAll(listOf(StoreProfile("p2", """{"id":"p2"}"""))) { putCallbacks.incrementAndGet() }
                fail("expected putAll to fail")
            } catch (_: StoreWriteException) {
            }
            assertEquals(0, putCallbacks.get())
            assertNull(writer.find("p2"))

            try {
                writer.delete("p1") { delCallbacks.incrementAndGet() }
                fail("expected delete to fail")
            } catch (_: StoreWriteException) {
            }
            assertEquals(0, delCallbacks.get())
            assertEquals("p1", writer.selectedId())

            failMode.set("none")
            writer.putAll(listOf(StoreProfile("p2", """{"id":"p2"}"""))) { putCallbacks.incrementAndGet() }
            writer.delete("p1") { delCallbacks.incrementAndGet() }
            assertEquals(1, putCallbacks.get())
            assertEquals(1, delCallbacks.get())
            assertEquals(4, asyncErrors.size)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun failedSaveAppsDoesNotClobberNewerSaveApps() {
        val executor = newExecutor()
        try {
            val firstStarted = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val backend = FakeBackend(
                onWriteApps = { apps ->
                    if (apps == setOf("com.bad")) {
                        firstStarted.countDown()
                        assertTrue(releaseFirst.await(5, TimeUnit.SECONDS))
                    }
                },
                writeAppsOk = { apps -> apps != setOf("com.bad") },
            )
            val writer = StoreWriter(
                initial = StoreSnapshot(apps = setOf("com.init")),
                backend = backend,
                ioExecutor = executor,
                isMainThread = { true },
            )

            val results = Collections.synchronizedList(ArrayList<Pair<String, Boolean>>())
            writer.saveApps(setOf("com.bad")) { ok, _, _ -> results.add("bad" to ok) }
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))

            writer.saveApps(setOf("com.good")) { ok, _, _ -> results.add("good" to ok) }
            assertEquals(setOf("com.good"), writer.apps())

            releaseFirst.countDown()
            drain(executor)

            assertEquals(listOf("bad" to false, "good" to true), results)
            assertEquals(setOf("com.good"), writer.apps())
            assertEquals(setOf("com.good"), backend.lastApps)
        } finally {
            executor.shutdownNow()
        }
    }

    private fun editDuplicate(
        writer: StoreWriter,
        active: Boolean = true,
        incoming: List<String> = listOf("b"),
        copies: List<String> = listOf("B"),
        reconnect: () -> Unit,
    ) {
        ProfileInput.saveAndReconnect(
            mapOf("a" to listOf("A"), "b" to copies, "c" to listOf("C")),
            incoming, "A",
            persist = { assigned, duplicate ->
                val entries = assigned.mapIndexed { i, id -> StoreProfile(id ?: "new", incoming[i]) }
                writer.putAll(entries, duplicate)
                entries.map { it.id }.toSet()
            },
            activeSelection = { if (active) writer.confirmed().selectedId else null },
            reconnect = reconnect,
        )
    }

    @Test
    fun editingProfileToSelectedDuplicateTransfersSelectionAndReconnectsOnceForBothOrders() {
        val executor = newExecutor()
        try {
            for (order in listOf(listOf("C", "A", "B"), listOf("C", "B", "A"))) {
                val backend = FakeBackend()
                val initial = StoreSnapshot(order.map { StoreProfile(it, it.lowercase()) }, "B")
                val writer = StoreWriter(initial, backend, executor)
                var reconnects = 0
                editDuplicate(writer) {
                    assertEquals("A", backend.lastSelected)
                    reconnects++
                }
                assertEquals(listOf("profiles+selected:C,A:A"), backend.events)
                assertEquals(listOf("C", "A"), writer.confirmed().profiles.map { it.id })
                assertEquals("b", writer.find("A"))
                assertEquals("A", writer.confirmed().selectedId)
                assertEquals(1, reconnects)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun editingDuplicateDoesNotReconnectInactiveOrUnrelatedTunnel() {
        val executor = newExecutor()
        try {
            val profiles = listOf("C", "A", "B").map { StoreProfile(it, it.lowercase()) }
            for (selected in listOf("B", "C")) {
                val writer = StoreWriter(StoreSnapshot(profiles, selected), FakeBackend(), executor)
                editDuplicate(writer, active = selected == "C") { fail("unexpected reconnect") }
                assertEquals(if (selected == "B") "A" else "C", writer.confirmed().selectedId)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun failedMergeKeepsSelectionAndCanBeRetried() {
        val executor = newExecutor()
        try {
            var attempts = 0
            val backend = FakeBackend(writeSelectedOk = {
                when (++attempts) {
                    1 -> false
                    2 -> error("write failed")
                    else -> true
                }
            })
            val initial = StoreSnapshot(listOf("C", "A", "B").map { StoreProfile(it, it.lowercase()) }, "B")
            val writer = StoreWriter(initial, backend, executor)
            var reconnects = 0
            for (failure in listOf(StoreWriteException::class.java, IllegalStateException::class.java)) {
                val error = runCatching { editDuplicate(writer) { reconnects++ } }.exceptionOrNull()
                assertEquals(failure, error?.javaClass)
                assertEquals(initial, writer.confirmed())
                assertEquals(0, reconnects)
            }
            editDuplicate(writer) { reconnects++ }
            assertEquals("A", writer.confirmed().selectedId)
            assertEquals(1, reconnects)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun mergeRemovesOnlyOneUnusedCopyAndKeepsRowsReusedByMultilineEdit() {
        val executor = newExecutor()
        try {
            val profiles = listOf("B", "B2", "A").map { StoreProfile(it, it.lowercase()) }
            val writer = StoreWriter(StoreSnapshot(profiles, "B"), FakeBackend(), executor)
            var reconnects = 0
            editDuplicate(writer, copies = listOf("B", "B2")) { reconnects++ }
            assertEquals(listOf("B2", "A"), writer.confirmed().profiles.map { it.id })
            assertEquals("A", writer.confirmed().selectedId)
            editDuplicate(writer, incoming = listOf("b", "b", "d"), copies = listOf("B2")) { reconnects++ }
            assertEquals(listOf("B2", "A", "new"), writer.confirmed().profiles.map { it.id })
            assertEquals("b", writer.find("B2"))
            assertEquals(2, reconnects)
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
