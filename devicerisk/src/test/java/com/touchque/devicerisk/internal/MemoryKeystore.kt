package com.touchque.devicerisk.internal

import java.security.KeyPair
import java.security.interfaces.ECPublicKey

/**
 * An in-memory Android Keystore for [KeystoreSealKey]: software P-256 keys per
 * alias, and a fake attestation chain whose leaf names the key's thumbprint and
 * the challenge, so a test can tell which key an attest sent.
 */
internal class MemoryKeystore : KeystoreAliases {
    val keys = linkedMapOf<String, KeyPair>()
    private val chains = mutableMapOf<String, List<String>>()

    /** Aliases whose key exists but can no longer sign (a key blob the Keystore cannot use). */
    val broken = mutableSetOf<String>()

    /** Every alias generate made, in order. */
    val generated = mutableListOf<String>()

    /** Every alias deleted while it held a key, in order. */
    val deleted = mutableListOf<String>()

    /** Called before a key is deleted (to look at the pointer at that moment). */
    var beforeDelete: (String) -> Unit = {}

    override fun contains(alias: String) = alias in keys

    override fun delete(alias: String) {
        if (alias !in keys) return
        beforeDelete(alias)
        keys.remove(alias)
        chains.remove(alias)
        broken.remove(alias)
        deleted += alias
    }

    override fun generate(alias: String, attestationChallenge: ByteArray?) {
        val pair = softwareKeyPair()
        keys[alias] = pair
        broken.remove(alias)
        generated += alias
        val thumbprint = P256.jwk(pair.public as ECPublicKey).thumbprint
        chains[alias] = if (attestationChallenge == null) {
            listOf(Bytes.b64("self|$thumbprint".toByteArray()))
        } else {
            listOf(leaf(thumbprint, attestationChallenge), Bytes.b64("root".toByteArray()))
        }
    }

    override fun publicJwk(alias: String): P256.Jwk? = keys[alias]?.let { P256.jwk(it.public as ECPublicKey) }

    override fun certificateChain(alias: String): List<String>? = chains[alias]

    override fun sign(alias: String, message: ByteArray): Signed? {
        if (alias in broken) throw java.security.InvalidKeyException("Keystore operation failed")
        val pair = keys[alias] ?: return null
        return Signed(P256.jwk(pair.public as ECPublicKey), P256.derToP1363(signDer(pair.private, message)))
    }

    fun thumbprintOf(alias: String): String? = publicJwk(alias)?.thumbprint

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
