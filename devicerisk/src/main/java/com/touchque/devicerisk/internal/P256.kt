package com.touchque.devicerisk.internal

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.security.PrivateKey
import java.security.PublicKey

/** P-256 encodings: X9.63 points, JWKs with 32-byte coordinates, RFC 7638 thumbprints and DER to P1363. */
internal object P256 {
    val params: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
    }

    /** A JWK of a P-256 public key; x and y are always 32 bytes (43 base64url characters). */
    data class Jwk(val x: String, val y: String) {
        fun toMap(): Map<String, Any?> = mapOf("crv" to "P-256", "kty" to "EC", "x" to x, "y" to y)

        /** RFC 7638: SHA-256 of {"crv","kty","x","y"} in that order, base64url. */
        val thumbprint: String
            get() = Bytes.b64url(Bytes.sha256("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"$x\",\"y\":\"$y\"}"))
    }

    /** A big-endian unsigned value left-padded to exactly 32 bytes (BigInteger.toByteArray may add or drop bytes). */
    fun fixed32(n: BigInteger): ByteArray {
        require(n.signum() >= 0 && n.bitLength() <= 256) { "not a 256-bit value" }
        val raw = n.toByteArray()
        val out = ByteArray(32)
        val take = minOf(raw.size, 32)
        System.arraycopy(raw, raw.size - take, out, 32 - take, take)
        return out
    }

    fun x963(key: ECPublicKey): ByteArray =
        byteArrayOf(0x04) + fixed32(key.w.affineX) + fixed32(key.w.affineY)

    fun jwk(key: ECPublicKey): Jwk = jwkOfX963(x963(key))

    fun jwkOfX963(point: ByteArray): Jwk {
        require(point.size == 65 && point[0] == 0x04.toByte()) { "not an uncompressed P-256 point" }
        return Jwk(Bytes.b64url(point.copyOfRange(1, 33)), Bytes.b64url(point.copyOfRange(33, 65)))
    }

    fun publicKey(point: ByteArray): PublicKey {
        require(point.size == 65 && point[0] == 0x04.toByte()) { "not an uncompressed P-256 point" }
        val w = ECPoint(BigInteger(1, point.copyOfRange(1, 33)), BigInteger(1, point.copyOfRange(33, 65)))
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(w, params))
    }

    fun privateKey(scalar: ByteArray): PrivateKey =
        KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, scalar), params))

    /**
     * An ECDSA signature in DER (what the Keystore returns) as P1363: r || s,
     * each left-padded to 32 bytes (what the report's seal carries).
     */
    fun derToP1363(der: ByteArray): ByteArray {
        var i = 0
        fun byte(): Int {
            require(i < der.size) { "truncated DER signature" }
            return der[i++].toInt() and 0xff
        }
        fun length(): Int {
            val first = byte()
            if (first < 0x80) return first
            val count = first and 0x7f
            require(count in 1..2) { "bad DER length" }
            var n = 0
            repeat(count) { n = (n shl 8) or byte() }
            return n
        }
        fun integer(): ByteArray {
            require(byte() == 0x02) { "not a DER INTEGER" }
            val len = length()
            require(len in 1..33 && i + len <= der.size) { "bad DER INTEGER length" }
            val value = der.copyOfRange(i, i + len)
            i += len
            var start = 0
            while (start < value.size - 1 && value[start] == 0.toByte()) start++
            val trimmed = value.copyOfRange(start, value.size)
            require(trimmed.size <= 32) { "DER INTEGER longer than 32 bytes" }
            return ByteArray(32 - trimmed.size) + trimmed
        }
        require(byte() == 0x30) { "not a DER SEQUENCE" }
        val seqLen = length()
        require(i + seqLen == der.size) { "bad DER SEQUENCE length" }
        val r = integer()
        val s = integer()
        require(i == der.size) { "trailing bytes in DER signature" }
        return r + s
    }
}
