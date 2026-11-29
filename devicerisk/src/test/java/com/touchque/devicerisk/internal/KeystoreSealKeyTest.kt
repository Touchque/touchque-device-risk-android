package com.touchque.devicerisk.internal

import com.touchque.devicerisk.internal.KeystoreSealKey.Companion.ALIAS
import com.touchque.devicerisk.internal.KeystoreSealKey.Companion.ALIAS_NEXT
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.rules.Timeout
import java.io.File
import java.security.ProviderException
import java.util.concurrent.TimeUnit

/** Stands for the process being killed at that point. */
private class ProcessDied : Error()

/** The real slot logic of [KeystoreSealKey] (two aliases and a pointer file) over an in-memory Keystore. */
class KeystoreSealKeyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** Bounds the waits on another thread. */
    @get:Rule
    val timeout: Timeout = Timeout.builder().withTimeout(120, TimeUnit.SECONDS).withLookingForStuckThread(true).build()

    private val store = MemoryKeystore()
    private val files = FaultyPointerFiles()
    private val folder by lazy { File(tmp.root, "touchque-device-risk") }
    /** The thumbprints of the keys Touchque knows, as the attest state gives them. */
    private var knownKeys = emptySet<String>()
    private val keys by lazy { KeystoreSealKey(lazy { folder }, store, files) { knownKeys } }
    private val pointer get() = File(folder, KeystoreSealKey.POINTER)
    private val message = "message".toByteArray()

    private fun pointerText(): String? = pointer.takeIf { it.isFile }?.readText()

    private fun signer(): String? = keys.sign(message)?.jwk?.thumbprint

    private fun challenge() = Bytes.random(32)

    @Test
    fun aFreshInstallPromotesItsFirstKeyAndWritesThePointer() {
        assertNull(keys.current())
        assertNull(keys.sign(message))
        val first = keys.generate(challenge())
        assertNotNull(first.certChain)
        // Before promote the new key never seals.
        assertNull(keys.current())
        assertNull(keys.sign(message))
        keys.promote()
        assertEquals(first.jwk, keys.current())
        assertEquals(first.jwk.thumbprint, signer())
        val alias = pointerText()
        assertNotNull("the pointer is written", alias)
        assertEquals(first.jwk.thumbprint, store.thumbprintOf(alias!!))
        assertEquals(setOf(alias), store.keys.keys)
        assertFalse(File(folder, KeystoreSealKey.POINTER + ".tmp").exists())
    }

    @Test
    fun aPendingKeyNeverSealsAndPromoteReplacesTheOldKeyPointerFirst() {
        val k1 = keys.generate(null).also { keys.promote() }.jwk
        val k1Alias = pointerText()!!
        val k2 = keys.generate(challenge()).jwk
        assertEquals(2, store.keys.size)
        assertEquals(k1, keys.current())
        assertEquals(k1.thumbprint, signer())

        var pointerAtDelete: String? = null
        store.beforeDelete = { if (it == k1Alias) pointerAtDelete = pointerText() }
        keys.promote()
        assertEquals(k2, keys.current())
        assertEquals(k2.thumbprint, signer())
        assertFalse("the old key is deleted", store.contains(k1Alias))
        assertEquals(listOf(k1Alias), store.deleted)
        val k2Alias = pointerText()!!
        assertNotEquals(k1Alias, k2Alias)
        assertEquals("the pointer names the new key before the old one is deleted", k2Alias, pointerAtDelete)
    }

    @Test
    fun discardDeletesOnlyThePendingKey() {
        val k1 = keys.generate(challenge()).also { keys.promote() }.jwk
        val k1Alias = pointerText()!!
        keys.generate(challenge())
        keys.discard()
        assertEquals(setOf(k1Alias), store.keys.keys)
        assertEquals(k1, keys.current())
        assertEquals(k1.thumbprint, signer())
        assertEquals(k1Alias, pointerText())
    }

    @Test
    fun aPlainKeyOnAFreshInstallIsTheCurrentKey() {
        val plain = keys.generate(null)
        assertNull(plain.certChain)
        keys.promote()
        assertNotNull("the pointer is written", pointerText())
        assertEquals(plain.jwk.thumbprint, signer())
        assertEquals(plain.jwk, keys.current())
    }

    @Test
    fun repairingAKeyThatCannotSignMakesTheNewKeyCurrent() {
        keys.generate(challenge())
        keys.promote()
        val oldAlias = pointerText()!!
        store.broken += oldAlias
        val failure = try {
            keys.sign(message)
            null
        } catch (e: Exception) {
            e
        }
        assertNotNull("a key that cannot sign is an error, not a missing key", failure)
        assertTrue(keys.isPermanent(failure!!))
        // Engine.repairKey: delete the current key, make a plain one, promote it.
        keys.deleteCurrent()
        val fresh = keys.generate(null)
        keys.promote()
        assertEquals(fresh.jwk, keys.current())
        assertEquals(fresh.jwk.thumbprint, signer())
        val newAlias = pointerText()!!
        assertNotEquals(oldAlias, newAlias)
        assertEquals(setOf(newAlias), store.keys.keys)
    }

    @Test
    fun aStalePendingKeyBesideTheCurrentOneNeverSealsAndIsReplaced() {
        val k1 = keys.generate(null).also { keys.promote() }.jwk
        val k1Alias = pointerText()!!
        // The process died between generate and promote.
        val stale = store.put(if (k1Alias == ALIAS) ALIAS_NEXT else ALIAS)
        val restarted = KeystoreSealKey(lazy { folder }, store)
        assertEquals(k1, restarted.current())
        assertEquals(k1.thumbprint, restarted.sign(message)!!.jwk.thumbprint)
        val k2 = restarted.generate(challenge()).jwk
        assertNotEquals(stale, k2.thumbprint)
        assertEquals(k1, restarted.current())
        restarted.promote()
        assertEquals(k2, restarted.current())
        assertEquals(1, store.keys.size)
    }

    @Test
    fun aStalePendingKeyOnAFreshInstallNeverSeals() {
        // A first start died between generate and promote: no pointer, the new key in the other slot.
        val stale = store.put(ALIAS_NEXT)
        assertNull(pointerText())
        assertNull("a pending key is not the current one", keys.current())
        assertNull("a pending key never seals", keys.sign(message))
        val first = keys.generate(challenge())
        assertNotEquals(stale, first.jwk.thumbprint)
        keys.promote()
        assertEquals(first.jwk.thumbprint, signer())
        assertEquals(first.jwk.thumbprint, store.thumbprintOf(pointerText()!!))
        assertEquals(1, store.keys.size)
    }

    @Test
    fun aPointerToAMissingKeyLeavesThePendingKeyInTheOtherSlotUnused() {
        folder.mkdirs()
        pointer.writeText(ALIAS_NEXT)
        val pending = store.put(ALIAS)
        assertNull(keys.current())
        assertNull(keys.sign(message))
        val fresh = keys.generate(challenge())
        assertNotEquals(pending, fresh.jwk.thumbprint)
        keys.promote()
        assertEquals(fresh.jwk.thumbprint, signer())
        assertEquals(fresh.jwk.thumbprint, store.thumbprintOf(pointerText()!!))
        assertEquals(1, store.keys.size)
    }

    @Test
    fun aLegacyKeyUnderTheFirstAliasWithoutAPointerIsTheCurrentKey() {
        val legacy = store.put(ALIAS)
        assertEquals(legacy, keys.current()!!.thumbprint)
        assertEquals(legacy, signer())
        val next = keys.generate(challenge())
        assertEquals("the new key is made beside it", setOf(ALIAS, ALIAS_NEXT), store.keys.keys)
        assertEquals(legacy, signer())
        keys.promote()
        assertEquals(ALIAS_NEXT, pointerText())
        assertEquals(next.jwk.thumbprint, signer())
        assertEquals(setOf(ALIAS_NEXT), store.keys.keys)
    }

    @Test
    fun aJunkPointerWithALegacyKeyAndALaterKeyNamesTheOlderLegacyKey() {
        folder.mkdirs()
        pointer.writeText("something else")
        val legacy = store.put(ALIAS)
        store.put(ALIAS_NEXT)
        assertEquals(legacy, signer())
    }

    @Test
    fun promoteWithoutAPendingKeyFailsAndKeepsTheCurrentKey() {
        val k1 = keys.generate(null).also { keys.promote() }.jwk
        val alias = pointerText()
        try {
            keys.promote()
            fail("expected no new key")
        } catch (e: IllegalStateException) {
        }
        assertEquals(k1, keys.current())
        assertEquals(alias, pointerText())
        assertTrue(store.contains(alias!!))
    }

    // A pointer that cannot be read, or holds junk (a torn write): the current key comes from the keys themselves.

    /** The usual layout after a first install: the first key in the second slot, the pointer naming it. */
    private fun firstInstall(): Pair<P256.Jwk, String> {
        val k1 = keys.generate(challenge()).also { keys.promote() }.jwk
        val alias = pointerText()!!
        assertEquals(ALIAS_NEXT, alias)
        return k1 to alias
    }

    private fun writePointer(text: String) {
        folder.mkdirs()
        pointer.writeText(text)
    }

    private fun <T> failureOf(block: () -> T): Exception? = try {
        block()
        null
    } catch (e: Exception) {
        e
    }

    @Test
    fun aPointerThatCannotBeReadKeepsTheKeyTouchqueKnowsInTheSecondSlot() {
        val (k1, alias) = firstInstall()
        knownKeys = setOf(k1.thumbprint)
        files.faults.fail("read")
        assertEquals(k1, keys.current())
        assertEquals(k1.thumbprint, signer())
        // A new key goes beside it; the current key is never deleted for it.
        val k2 = keys.generate(challenge()).jwk
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(k1, keys.current())
        assertTrue(store.contains(alias))
        keys.discard()
        assertEquals(listOf(ALIAS), store.deleted)
        assertEquals(k1, keys.current())
        assertNotEquals(k1, k2)
        assertEquals("the pointer is not rewritten on a read fault", alias, pointerText())
    }

    @Test
    fun aPointerThatCannotBeReadWithoutAKeyTouchqueKnowsChangesNothing() {
        val (k1, alias) = firstInstall()
        files.faults.fail("read")
        for (op in listOf<() -> Any?>({ keys.current() }, { keys.sign(message) }, { keys.generate(null) }, { keys.promote() }, { keys.discard() }, { keys.deleteCurrent() })) {
            assertNotNull(failureOf(op))
        }
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(1, store.generated.size)
        files.faults.heal("read")
        assertEquals(k1, keys.current())
        assertEquals(alias, pointerText())
    }

    @Test
    fun anEmptyPointerAfterAPowerLossKeepsTheOnlyKeyAndIsRewritten() {
        val (k1, alias) = firstInstall()
        writePointer("")
        assertEquals(k1, keys.current())
        assertEquals("the pointer is written again", alias, pointerText())
        keys.generate(null)
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(k1.thumbprint, signer())
    }

    @Test
    fun aJunkPointerWithBothKeysNamesTheOlderKeyNeverThePendingOne() {
        val (k1, alias) = firstInstall()
        val k2 = keys.generate(challenge()).jwk
        writePointer("touchque_device_ri")
        assertEquals("the older key is the current one", k1, keys.current())
        assertEquals(k1.thumbprint, signer())
        assertEquals(alias, pointerText())
        keys.promote()
        assertEquals(k2, keys.current())
        assertEquals(listOf(alias), store.deleted)
    }

    @Test
    fun aJunkPointerWithBothKeysAndNoCreationDateChangesNothing() {
        val (k1, alias) = firstInstall()
        keys.generate(challenge())
        writePointer("junk")
        store.faults.fail("creationDate")
        assertNotNull(failureOf { keys.current() })
        assertNotNull(failureOf { keys.sign(message) })
        assertNotNull(failureOf { keys.generate(null) })
        assertNotNull(failureOf { keys.promote() })
        assertNotNull(failureOf { keys.discard() })
        assertNotNull(failureOf { keys.deleteCurrent() })
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(2, store.generated.size)
        store.faults.heal("creationDate")
        assertEquals(k1, keys.current())
        assertEquals(alias, pointerText())
    }

    @Test
    fun aJunkPointerWithoutKeysMeansTheFirstAlias() {
        writePointer("\u0000\u0000")
        assertNull(keys.current())
        assertNull(keys.sign(message))
        val first = keys.generate(challenge())
        keys.promote()
        assertEquals(first.jwk, keys.current())
        assertEquals(ALIAS_NEXT, pointerText())
    }

    // The pointer is written durably, and never deleted.

    @Test
    fun thePointerIsSyncedAndRenamedBeforeTheOldKeyIsDeleted() {
        firstInstall()
        keys.generate(challenge())
        files.ops.clear()
        store.beforeDelete = { files.ops += "delete $it" }
        keys.promote()
        val tmpName = KeystoreSealKey.POINTER + ".tmp"
        assertEquals(
            listOf("write $tmpName", "fsync $tmpName", "replace $tmpName ${KeystoreSealKey.POINTER}", "fsync folder ${folder.name}", "delete $ALIAS_NEXT"),
            files.ops,
        )
    }

    @Test
    fun aFailedRenameNeverDeletesThePointerAndKeepsBothKeys() {
        val (k1, alias) = firstInstall()
        keys.generate(challenge())
        files.faults.fail("replace", times = 1)
        var pointerAfterRename: String? = "unset"
        store.beforeDelete = { pointerAfterRename = pointerText() }
        assertNotNull(failureOf { keys.promote() })
        assertEquals("the pointer is never deleted", alias, pointerText())
        assertEquals("unset", pointerAfterRename)
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(setOf(ALIAS, ALIAS_NEXT), store.keys.keys)
        assertEquals("the current key stays current", k1, keys.current())
        assertEquals(k1.thumbprint, signer())
        // The pending key stays pending: the next generate replaces it.
        val k3 = keys.generate(null).jwk
        assertEquals(listOf(ALIAS), store.deleted)
        assertEquals(k1, keys.current())
        keys.promote()
        assertEquals(k3, keys.current())
    }

    @Test
    fun aTmpFileThatCannotBeWrittenOrSyncedLeavesEverythingAsItWas() {
        for (step in listOf("write", "fsync")) {
            val k1 = keys.current() ?: firstInstall().first
            val alias = pointerText()
            keys.generate(challenge())
            files.faults.fail(step, times = 1)
            assertNotNull("$step: promote fails", failureOf { keys.promote() })
            assertEquals(step, alias, pointerText())
            assertEquals(step, k1, keys.current())
            assertEquals(step, 2, store.keys.size)
            keys.discard()
        }
    }

    @Test
    fun aFolderThatCannotBeSyncedStillPromotesButKeepsTheOldKeyAsASpare() {
        val (k1, alias) = firstInstall()
        val k2 = keys.generate(challenge()).jwk
        files.faults.fail("fsyncFolder")
        keys.promote()
        assertEquals(k2, keys.current())
        assertEquals(ALIAS, pointerText())
        // The rename may not be on the disk yet: the old key is not deleted, so a lost rename still finds it.
        assertEquals(emptyList<String>(), store.deleted)
        assertEquals(k1.thumbprint, store.thumbprintOf(alias))
        // The next generate replaces the spare.
        files.faults.heal("fsyncFolder")
        keys.generate(null)
        assertEquals(listOf(alias), store.deleted)
        assertEquals(k2, keys.current())
    }

    @Test
    fun aFreshInstallSyncsTheNewFolderIntoItsParent() {
        firstInstall()
        assertTrue(files.ops.toString(), "fsync folder ${tmp.root.name}" in files.ops)
        assertTrue(files.ops.indexOf("fsync folder ${tmp.root.name}") < files.ops.indexOfFirst { it.startsWith("replace") })
    }

    // The old key left beside the current one by a promote whose delete failed (or a process that died after the
    // rename) is older than the current key: a pointer read fault must never make it current again.

    /** A promote whose delete of the old key failed: the new key current, the replaced one still in the other slot. */
    private fun leftoverOldKey(): Triple<P256.Jwk, P256.Jwk, String> {
        val (k1, oldAlias) = firstInstall()
        val k2 = keys.generate(challenge()).jwk
        store.faults.fail("delete", times = 1)
        keys.promote()
        store.faults.heal("delete")
        assertEquals(ALIAS, pointerText())
        assertEquals(k2, keys.current())
        assertEquals(k1.thumbprint, store.thumbprintOf(oldAlias))
        return Triple(k1, k2, oldAlias)
    }

    @Test
    fun aReadFaultWithALeftoverOldKeyNeverMakesTheOldKeyCurrent() {
        val (k1, k2, _) = leftoverOldKey()
        files.faults.fail("read", times = 1)
        val read = runCatching { keys.current() }.getOrNull()
        assertNotEquals("the replaced key is never the current one", k1, read)
        assertEquals("the pointer is not rewritten on a read fault", ALIAS, pointerText())
        assertEquals(k2, keys.current())
        assertEquals(k2.thumbprint, signer())
    }

    @Test
    fun aReadFaultWithALeftoverOldKeyKeepsSealingWithTheKeyTouchqueKnows() {
        val (k1, k2, oldAlias) = leftoverOldKey()
        knownKeys = setOf(k2.thumbprint)
        files.faults.fail("read")
        assertEquals(k2, keys.current())
        assertEquals(k2.thumbprint, signer())
        // A new key goes into the old key's slot; the attested key is never deleted for it.
        keys.generate(null)
        assertEquals(listOf(oldAlias), store.deleted)
        assertEquals(k2.thumbprint, store.thumbprintOf(ALIAS))
        assertEquals(ALIAS, pointerText())
        assertNotEquals(k1, k2)
    }

    @Test
    fun aJunkPointerWithALeftoverOldKeyNamesTheKeyTouchqueKnowsNotTheOlderOne() {
        val (_, k2, _) = leftoverOldKey()
        knownKeys = setOf(k2.thumbprint)
        writePointer("touchque_device_ri")
        assertEquals(k2, keys.current())
        assertEquals(ALIAS, pointerText())
    }

    @Test
    fun aJunkPointerWithBothKeysOfTheSameCreationDateStillResolves() {
        val (k1, alias) = firstInstall()
        keys.generate(challenge())
        // keystore1 reports the creation time in whole seconds: two keys made within one second tie.
        store.setCreated(ALIAS, 1_795_683_600_000L)
        store.setCreated(ALIAS_NEXT, 1_795_683_600_000L)
        writePointer("junk")
        val first = failureOf { keys.current() }
        assertNull("a tie never wedges the seal key: $first", first)
        assertNotNull(pointerText()?.takeIf { it == ALIAS || it == ALIAS_NEXT })
        assertNotNull(keys.sign(message))
        assertTrue(store.contains(alias))
        // With the attest state, the key Touchque knows wins the tie.
        writePointer("junk")
        knownKeys = setOf(k1.thumbprint)
        assertEquals(k1, keys.current())
        assertEquals(alias, pointerText())
    }

    @Test
    fun signFailuresAreForGoodOnlyWhereTheKeystoreSaysSo() {
        val unrecoverable = java.security.UnrecoverableKeyException("Failed to obtain information about key")
        // Android 8-11: the old Keystore cannot load the key.
        assertTrue(SignFailures.isPermanent(unrecoverable, sdk = 26))
        assertTrue(SignFailures.isPermanent(unrecoverable, sdk = 30))
        // Android 12: keystore2 wraps a system error in it too.
        assertFalse(SignFailures.isPermanent(unrecoverable, sdk = 31))
        assertFalse(SignFailures.isPermanent(unrecoverable, sdk = 32))
        assertTrue(SignFailures.isPermanent(android.security.keystore.KeyPermanentlyInvalidatedException(), sdk = 31))
        assertFalse(SignFailures.isPermanent(java.security.InvalidKeyException("Keystore operation failed"), sdk = 26))
    }

    @Test
    fun aLeftoverTmpFileNeitherCountsNorBlocksTheNextPromote() {
        val (k1, alias) = firstInstall()
        File(folder, KeystoreSealKey.POINTER + ".tmp").writeText(if (alias == ALIAS) ALIAS_NEXT else ALIAS)
        assertEquals(k1, keys.current())
        val k2 = keys.generate(null).jwk
        assertEquals(k1, keys.current())
        keys.promote()
        assertEquals(k2, keys.current())
        assertFalse(File(folder, KeystoreSealKey.POINTER + ".tmp").exists())
    }

    @Test
    fun aProcessThatDiesBetweenTheRenameAndTheDeleteKeepsTheNewKeyCurrent() {
        val (k1, alias) = firstInstall()
        val k2 = keys.generate(challenge()).jwk
        files.afterReplace = { throw ProcessDied() }
        try {
            keys.promote()
            fail("the process died")
        } catch (_: ProcessDied) {
        }
        files.afterReplace = {}
        val restarted = KeystoreSealKey(lazy { folder }, store, files)
        assertEquals(k2, restarted.current())
        assertEquals(k2.thumbprint, restarted.sign(message)!!.jwk.thumbprint)
        // The old key is now the spare in the other slot: the next generate replaces it.
        assertTrue(store.contains(alias))
        restarted.generate(null)
        assertEquals(listOf(alias), store.deleted)
        assertEquals(k2, restarted.current())
        assertNotEquals(k1, k2)
    }

    // Keystore errors are not a missing key.

    @Test
    fun aKeystoreErrorWhileReadingTheKeyIsAnErrorNotAMissingKey() {
        val (k1, _) = firstInstall()
        store.faults.fail("publicJwk", times = 1)
        assertNotNull(failureOf { keys.current() })
        assertEquals(k1, keys.current())
    }

    @Test
    fun aBusyKeystoreWhileSigningIsAnErrorThatMayPass() {
        firstInstall()
        store.faults.fail("sign", times = 1)
        val busy = failureOf { keys.sign(message) }
        assertNotNull("a busy Keystore is an error, not a missing key", busy)
        assertFalse(keys.isPermanent(busy!!))
        assertNotNull(keys.sign(message))
        assertFalse(keys.isPermanent(java.security.InvalidKeyException("Keystore operation failed", ProviderException("SYSTEM_ERROR"))))
        assertTrue(keys.isPermanent(android.security.keystore.KeyPermanentlyInvalidatedException()))
        assertTrue(keys.isPermanent(java.security.UnrecoverableKeyException("Failed to obtain information about key")))
        assertTrue(keys.isPermanent(java.security.InvalidKeyException("Keystore operation failed").apply { initCause(java.security.UnrecoverableKeyException()) }))
    }

    @Test
    fun aFailedContainsOrGenerateChangesNothing() {
        val (k1, alias) = firstInstall()
        store.faults.fail("generate", times = 1)
        assertNotNull(failureOf { keys.generate(challenge()) })
        assertEquals(k1, keys.current())
        keys.generate(challenge())
        store.faults.fail("contains", times = 1)
        assertNotNull(failureOf { keys.promote() })
        assertEquals(alias, pointerText())
        assertEquals(k1, keys.current())
        assertEquals(2, store.keys.size)
    }

    @Test
    fun aFailedDeleteOfAnOldPendingKeyStillMakesTheNewKey() {
        val (k1, _) = firstInstall()
        store.put(ALIAS)
        store.faults.fail("delete", times = 1)
        val k2 = keys.generate(challenge()).jwk
        assertEquals(k2.thumbprint, store.thumbprintOf(ALIAS))
        assertEquals(k1, keys.current())
    }

    // One process-wide lock: two instances (a second configure) never interleave.

    @Test
    fun twoInstancesNeverRunASlotOperationAtTheSameTime() {
        firstInstall()
        keys.generate(challenge())
        val other = KeystoreSealKey(lazy { folder }, store, files)
        val generatedBefore = store.generated.size
        var generatedWhileLocked = -1
        var waited = false
        val worker = Thread { other.generate(null) }
        store.beforeDelete = {
            store.beforeDelete = {}
            worker.start()
            // Inside the promote, which holds the lock: the other instance's generate must block on it (its first
            // step); without the lock it would run to its end at once.
            waited = awaitBlockedInGenerateOrEnded(worker)
            generatedWhileLocked = store.generated.size
        }
        keys.promote()
        worker.join()
        assertTrue("the other instance waited for the promote", waited)
        assertEquals("the other instance made no key during the promote", generatedBefore, generatedWhileLocked)
        assertEquals(generatedBefore + 1, store.generated.size)
        assertEquals(ALIAS, pointerText())
        assertEquals(2, store.keys.size)
    }

    /**
     * Waits (on real state, not on time) until [thread] has ended (false) or is blocked entering
     * [KeystoreSealKey.generate]'s lock (true). [timeout] bounds the wait.
     */
    private fun awaitBlockedInGenerateOrEnded(thread: Thread): Boolean {
        while (true) {
            when (thread.state) {
                Thread.State.TERMINATED -> return false
                Thread.State.BLOCKED ->
                    if (thread.stackTrace.firstOrNull()?.let { it.className == KeystoreSealKey::class.java.name && it.methodName == "generate" } == true) return true
                else -> {}
            }
            Thread.sleep(1)
        }
    }
}
