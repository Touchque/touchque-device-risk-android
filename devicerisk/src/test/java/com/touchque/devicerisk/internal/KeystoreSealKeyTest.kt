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
import java.io.File

/** The real slot logic of [KeystoreSealKey] (two aliases and a pointer file) over an in-memory Keystore. */
class KeystoreSealKeyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val store = MemoryKeystore()
    private val folder by lazy { File(tmp.root, "touchque-device-risk") }
    private val keys by lazy { KeystoreSealKey(lazy { folder }, store) }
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
        assertNull(keys.sign(message))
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
    fun anUnreadablePointerMeansTheFirstAlias() {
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
}
