package com.touchque.devicerisk.internal

import android.security.keystore.KeyPermanentlyInvalidatedException
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyPair
import java.security.ProviderException
import java.security.interfaces.ECPublicKey

/**
 * Scripted failures by operation name: [fail] makes the next [times] calls of
 * an operation throw (after [after] calls that still work).
 */
internal class Faults {
    private class Plan(var skip: Int, var left: Int)

    private val plans = mutableMapOf<String, Plan>()

    /** Calls of each operation so far, failed or not. */
    val calls = mutableMapOf<String, Int>()

    fun fail(op: String, times: Int = Int.MAX_VALUE, after: Int = 0) {
        plans[op] = Plan(after, times)
    }

    fun heal(op: String) {
        plans.remove(op)
    }

    fun check(op: String, error: () -> Exception) {
        calls[op] = (calls[op] ?: 0) + 1
        val plan = plans[op] ?: return
        if (plan.skip > 0) {
            plan.skip--
            return
        }
        if (plan.left <= 0) return
        if (plan.left != Int.MAX_VALUE) plan.left--
        throw error()
    }
}

/**
 * An in-memory Android Keystore for [KeystoreSealKey]: software P-256 keys per
 * alias, a creation time per key, and a fake attestation chain whose leaf names
 * the key's thumbprint and the challenge, so a test can tell which key an
 * attest sent. [faults] makes any operation fail as a busy Keystore does
 * ("contains", "delete", "generate", "generateAttested", "sign", "publicJwk",
 * "publicJwk:<alias>", "creationDate").
 */
internal class MemoryKeystore : KeystoreAliases {
    val keys = linkedMapOf<String, KeyPair>()
    private val chains = mutableMapOf<String, List<String>>()
    private val created = mutableMapOf<String, Long>()
    private var clock = 1_795_683_600_000L

    val faults = Faults()

    /** The error a failing operation throws: one that may pass (keystore2 BUSY or SYSTEM_ERROR). */
    var transientError: () -> Exception = { ProviderException("Keystore operation failed: BUSY") }

    /** Aliases whose key exists but can no longer sign (a key the Keystore invalidated for good). */
    val broken = mutableSetOf<String>()

    /** The error signing with a [broken] key throws. */
    var brokenError: () -> Exception = { KeyPermanentlyInvalidatedException() }

    /** Every alias generate made, in order. */
    val generated = mutableListOf<String>()

    /** Every alias deleted while it held a key, in order. */
    val deleted = mutableListOf<String>()

    /** Called before a key is deleted (to look at the pointer at that moment). */
    var beforeDelete: (String) -> Unit = {}

    override fun contains(alias: String): Boolean {
        faults.check("contains", transientError)
        return alias in keys
    }

    override fun delete(alias: String) {
        faults.check("delete", transientError)
        if (alias !in keys) return
        beforeDelete(alias)
        keys.remove(alias)
        chains.remove(alias)
        created.remove(alias)
        broken.remove(alias)
        deleted += alias
    }

    override fun generate(alias: String, attestationChallenge: ByteArray?) {
        faults.check("generate", transientError)
        if (attestationChallenge != null) faults.check("generateAttested", transientError)
        val pair = softwareKeyPair()
        keys[alias] = pair
        created[alias] = ++clock
        broken.remove(alias)
        generated += alias
        val thumbprint = P256.jwk(pair.public as ECPublicKey).thumbprint
        chains[alias] = if (attestationChallenge == null) {
            listOf(Bytes.b64("self|$thumbprint".toByteArray()))
        } else {
            listOf(leaf(thumbprint, attestationChallenge), Bytes.b64("root".toByteArray()))
        }
    }

    override fun publicJwk(alias: String): P256.Jwk? {
        faults.check("publicJwk", transientError)
        faults.check("publicJwk:$alias", transientError)
        return keys[alias]?.let { P256.jwk(it.public as ECPublicKey) }
    }

    override fun certificateChain(alias: String): List<String>? = chains[alias]

    override fun sign(alias: String, message: ByteArray): Signed? {
        faults.check("sign", transientError)
        if (alias in broken) throw brokenError()
        val pair = keys[alias] ?: return null
        return Signed(P256.jwk(pair.public as ECPublicKey), P256.derToP1363(signDer(pair.private, message)))
    }

    override fun creationDate(alias: String): Long? {
        faults.check("creationDate", transientError)
        return created[alias]
    }

    /** Sets the creation time the Keystore reports for the key under [alias] (keystore1 counts in whole seconds). */
    fun setCreated(alias: String, ms: Long) {
        created[alias] = ms
    }

    fun thumbprintOf(alias: String): String? = keys[alias]?.let { P256.jwk(it.public as ECPublicKey).thumbprint }

    /** A key nobody promoted, as a process that died between generate and promote leaves it. */
    fun put(alias: String): String {
        generate(alias, null)
        return thumbprintOf(alias)!!
    }

    companion object {
        private const val LEAF = "leaf|"

        fun leaf(thumbprint: String, challenge: ByteArray) = Bytes.b64("$LEAF$thumbprint|".toByteArray() + challenge)

        /** The thumbprint of the key a fake chain's leaf (base64) was made for. */
        fun thumbprintOfLeaf(leafB64: String): String {
            val text = String(java.util.Base64.getDecoder().decode(leafB64), Charsets.ISO_8859_1)
            require(text.startsWith(LEAF)) { "not a fake attested leaf" }
            return text.removePrefix(LEAF).substringBefore('|')
        }
    }
}

/**
 * The pointer's file operations on the real disk, with scripted failures
 * ("read", "write", "fsync", "replace", "fsyncFolder") and a log of every
 * operation in order, so a test sees what reached the disk and when.
 */
internal class FaultyPointerFiles : PointerFiles {
    val faults = Faults()

    /** Every operation, in order: "write <name>", "fsync <name>", "replace <from> <to>", "fsync folder <name>". */
    val ops = mutableListOf<String>()

    /** Called after a rename went through (to stop the process there). */
    var afterReplace: () -> Unit = {}

    override fun read(file: File): String {
        faults.check("read") { IOException("${file.path}: open failed: EMFILE (Too many open files)") }
        return DiskPointerFiles.read(file)
    }

    override fun writeSynced(file: File, text: String) {
        ops += "write ${file.name}"
        faults.check("write") { IOException("${file.path}: write failed: ENOSPC (No space left on device)") }
        file.writeText(text)
        ops += "fsync ${file.name}"
        faults.check("fsync") { IOException("${file.path}: fsync failed: EIO (I/O error)") }
    }

    override fun replace(source: File, target: File) {
        ops += "replace ${source.name} ${target.name}"
        faults.check("replace") { IOException("rename failed: EACCES (Permission denied)") }
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        afterReplace()
    }

    override fun syncFolder(folder: File) {
        ops += "fsync folder ${folder.name}"
        faults.check("fsyncFolder") { IOException("fsync failed: EINVAL (Invalid argument)") }
    }
}
