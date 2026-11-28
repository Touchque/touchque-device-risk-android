package com.touchque.devicerisk.internal

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** base64url without padding (RFC 4648 section 5), standard base64, hex and SHA-256. */
internal object Bytes {
    private val random = SecureRandom()

    fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun fromB64url(text: String): ByteArray = Base64.getUrlDecoder().decode(text)

    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun hex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xff
            out.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
        }
        return out.toString()
    }

    fun fromHex(text: String): ByteArray {
        require(text.length % 2 == 0) { "odd hex length" }
        return ByteArray(text.length / 2) { i -> text.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun sha256(text: String): ByteArray = sha256(text.toByteArray(Charsets.UTF_8))

    fun random(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    private val HEX = "0123456789abcdef".toCharArray()
}
