package com.touchque.devicerisk.internal

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** HKDF with HMAC-SHA256 (RFC 5869). */
internal object Hkdf {
    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        // An empty salt is HashLen zero bytes (RFC 5869 section 2.2); a JCA Mac refuses an empty key.
        val key = if (salt.isEmpty()) ByteArray(32) else salt
        return Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(ikm) }
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "bad HKDF length" }
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
        val out = ByteArray(length)
        var t = ByteArray(0)
        var done = 0
        var counter = 1
        while (done < length) {
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val take = minOf(t.size, length - done)
            System.arraycopy(t, 0, out, done, take)
            done += take
            counter++
        }
        return out
    }

    fun derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray = expand(extract(salt, ikm), info, length)
}

/** Touchque's report key: the public half only (the private half never leaves Touchque's servers). */
internal class ReportKey(val kid: String, val publicX963: ByteArray) {
    companion object {
        /** The same key as the web tag @touchque/device-risk 3.2.0 (kid 9d8a2f55). */
        val PRODUCTION = ReportKey(
            kid = "9d8a2f55",
            publicX963 = byteArrayOf(0x04) +
                Bytes.fromB64url("QXrbInfJL8yPadD1kbcSDFajSop7_-DoK7oTbEO5sGU") +
                Bytes.fromB64url("LqIO9D9uliBoFiR1kLk_1hT3eKvoFQqqkhydzFAkM5Y"),
        )
    }
}

/**
 * The tqe1 envelope: only Touchque can open the report.
 *
 *   tqe1.<kid>.<ephemeral public X9.63>.<iv>.<ciphertext || tag>   (base64url parts)
 *
 * shared = ECDH(ephemeral, report key); aesKey = HKDF-SHA256(shared, salt =
 * the ephemeral public key (65 bytes), info "touchque-device-report:v1", 32);
 * AES-256-GCM with a 128-bit tag and AAD "tqe1.<kid>".
 */
internal object Envelope {
    private const val INFO = "touchque-device-report:v1"

    fun seal(plaintext: String, reportKey: ReportKey, ephemeral: KeyPair = newEphemeral(), iv: ByteArray = Bytes.random(12)): String {
        require(iv.size == 12) { "the IV is 12 bytes" }
        val ephemeralPublic = P256.x963(ephemeral.public as ECPublicKey)
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(P256.publicKey(reportKey.publicX963), true)
            generateSecret()
        }
        val aesKey = Hkdf.derive(shared, ephemeralPublic, INFO.toByteArray(Charsets.UTF_8), 32)
        val aad = "tqe1.${reportKey.kid}"
        val ct = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
            updateAAD(aad.toByteArray(Charsets.UTF_8))
            doFinal(plaintext.toByteArray(Charsets.UTF_8))
        }
        return listOf("tqe1", reportKey.kid, Bytes.b64url(ephemeralPublic), Bytes.b64url(iv), Bytes.b64url(ct)).joinToString(".")
    }

    /** A software P-256 key for one envelope only (never the Keystore). */
    fun newEphemeral(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
}
