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
}
