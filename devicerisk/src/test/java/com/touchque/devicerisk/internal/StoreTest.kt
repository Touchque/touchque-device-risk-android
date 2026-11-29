package com.touchque.devicerisk.internal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** The attest state file: written durably, and a file that cannot be read is an error, not an empty state. */
class StoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val files = FaultyPointerFiles()
    private val folder by lazy { File(tmp.root, "touchque-device-risk") }
    private val store by lazy { FileStateStore(lazy { folder }, files) }
    private val full = AttestState(
        attestedFor = "t1|https://api.touchque.com|tqpk_x", completedFor = "t1|https://api.touchque.com|tqpk_x",
        completedBuild = "build", backoffUntil = 1, retryAfterUntil = 2, retryAt = 3, failures = 4, keystoreFailures = 5,
        attestUnavailable = true, attestUnsupported = true, keyNotSaved = true, unsupportedBuild = "b", unsupportedUntil = 6,
        signFailingKey = "t1", signFailures = 2, signFailingSince = 7,
    )

    @Test
    fun noFileIsAnEmptyStateAndEveryFieldRoundTrips() {
        assertEquals(AttestState(), store.load())
        store.save(full)
        assertEquals(full, store.load())
        assertEquals(full, FileStateStore(lazy { folder }).load())
        assertEquals(setOf("t1"), full.knownKeys())
    }

    @Test
    fun theStateIsSyncedAndRenamedInOneStep() {
        store.save(AttestState())
        files.ops.clear()
        store.save(full)
        val name = "attest.properties"
        assertEquals(listOf("write $name.tmp", "fsync $name.tmp", "replace $name.tmp $name", "fsync folder ${folder.name}"), files.ops)
        assertFalse(File(folder, "$name.tmp").exists())
    }

    @Test
    fun aNewFolderIsSyncedIntoItsParent() {
        store.save(full)
        assertEquals("fsync folder ${tmp.root.name}", files.ops.first())
    }

    @Test
    fun aFailedWriteOrRenameKeepsTheOldState() {
        store.save(full)
        for (step in listOf("write", "fsync", "replace")) {
            files.faults.fail(step, times = 1)
            store.save(AttestState())
            assertEquals(step, full, store.load())
        }
    }

    @Test
    fun aFileThatCannotBeReadIsAnErrorNotAnEmptyState() {
        store.save(full)
        files.faults.fail("read", times = 1)
        try {
            store.load()
            fail("expected an error")
        } catch (e: IOException) {
        }
        assertEquals(full, store.load())
    }

    @Test
    fun updateChangesTheLatestStateInOneStep() {
        store.save(full)
        store.update { it.copy(failures = it.failures + 1) }
        assertEquals(5, store.load().failures)
        files.faults.fail("read", times = 1)
        try {
            store.update { AttestState() }
            fail("an update never writes over a state it could not read")
        } catch (e: IOException) {
        }
        assertEquals(5, store.load().failures)
        assertTrue(store.load().attestUnsupported)
    }

    @Test
    fun tryUpdateThrowsOnAStateItCannotReadAndSwallowsAFailedWrite() {
        store.save(full)
        files.faults.fail("read", times = 1)
        try {
            store.tryUpdate { AttestState() }
            fail("a best-effort update never writes over a state it could not read")
        } catch (e: IOException) {
        }
        assertEquals(full, store.load())
        // A failed write is swallowed, as save does; update (identify's) throws it.
        files.faults.fail("write", times = 1)
        store.tryUpdate { it.copy(failures = 9) }
        assertEquals(full, store.load())
        files.faults.fail("replace", times = 1)
        try {
            store.update { it.copy(failures = 9) }
            fail("update reports a failed write")
        } catch (e: IOException) {
        }
        assertEquals(full, store.load())
        store.tryUpdate { it.copy(failures = 9) }
        assertEquals(full.copy(failures = 9), store.load())
    }

    @Test
    fun tryUpdateMakesTheChangeToTheStateReadBeforeWhenTheStateCannotBeReadAgain() {
        store.save(full)
        val before = store.load()
        files.faults.fail("read", times = 1)
        store.tryUpdate(before) { it.copy(failures = it.failures + 1) }
        assertEquals(full.copy(failures = full.failures + 1), store.load())
        // A read that works: the change is made to the state as it is now, not to the one read before.
        store.update { it.copy(signFailures = 9) }
        store.tryUpdate(before) { it.copy(retryAt = 8) }
        assertEquals(full.copy(failures = full.failures + 1, signFailures = 9, retryAt = 8), store.load())
        // A failed write is still swallowed.
        files.faults.fail("read", times = 1)
        files.faults.fail("write", times = 1)
        store.tryUpdate(before) { AttestState() }
        assertEquals(full.copy(failures = full.failures + 1, signFailures = 9, retryAt = 8), store.load())
    }

    @Test
    fun tryUpdateWritesNothingWhenNothingChanges() {
        store.save(full)
        files.ops.clear()
        store.tryUpdate { it.copy() }
        assertEquals(emptyList<String>(), files.ops)
    }

    /** [thread] waits for the store's lock (its top frame is in FileStateStore, not another monitor). */
    private fun waitsForTheStore(thread: Thread) =
        thread.state == Thread.State.BLOCKED && thread.stackTrace.firstOrNull()?.className?.startsWith(FileStateStore::class.java.name) == true

    @Test
    fun anUpdateFromAnotherThreadWaitsForABestEffortUpdateAndBothStay() {
        store.save(full)
        val other = AtomicReference<Thread>()
        val failures = ConcurrentLinkedQueue<Throwable>()
        store.tryUpdate { s ->
            // While this change runs (the lock held), another thread's update can only wait for it.
            val t = Thread {
                try {
                    store.update { it.copy(signFailures = it.signFailures + 1) }
                } catch (e: Throwable) {
                    failures += e
                }
            }
            other.set(t)
            t.start()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60)
            while (t.isAlive && !waitsForTheStore(t)) {
                if (System.nanoTime() - deadline > 0) throw AssertionError("the other update neither ended nor waited: ${t.stackTrace.toList()}")
                Thread.yield()
            }
            assertTrue("the other update waits for the lock", t.isAlive)
            s.copy(failures = s.failures + 1)
        }
        other.get().join()
        assertEquals(emptyList<Throwable>(), failures.toList())
        val s = store.load()
        assertEquals(full.failures + 1, s.failures)
        assertEquals(full.signFailures + 1, s.signFailures)
    }
}
