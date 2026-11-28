package com.touchque.devicerisk.internal

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.math.BigDecimal
import java.security.KeyFactory
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The shared golden vectors, fixtures/device-risk-mobile-vectors.json: in the
 * repository's fixtures/ folder, or in the fixtures/ folder one level above the
 * repository when it sits inside a larger checkout. Gradle passes the folder it
 * found as touchque.fixtures; without Gradle, both places are tried from the
 * module folder.
 */
internal object Vectors {
    private const val NAME = "device-risk-mobile-vectors.json"

    val json: JSONObject by lazy {
        val dirs = listOfNotNull(System.getProperty("touchque.fixtures")) + listOf("../fixtures", "../../fixtures")
        val file = dirs.map { File(it, NAME) }.firstOrNull { it.isFile }
            ?: error("fixtures/$NAME not found (looked in ${dirs.joinToString { File(it).absolutePath }})")
        JSONObject(file.readText())
    }

    fun obj(path: String): JSONObject = path.split('.').fold(json) { o, k -> o.getJSONObject(k) }
}

/**
 * The shared test files in fixtures/ (the vectors, the TLS pin list), found the
 * same way as [Vectors]: the folder Gradle passes as touchque.fixtures, then
 * the repository's fixtures/ folder, then the one a level above it. A missing
 * file fails the test that reads it: the file is what the test checks.
 */
internal object Fixtures {
    private val dirs get() = listOfNotNull(System.getProperty("touchque.fixtures")) + listOf("../fixtures", "../../fixtures")

    fun file(name: String): File = dirs.map { File(it, name) }.firstOrNull { it.isFile }
        ?: error("fixtures/$name not found (looked in ${dirs.joinToString { File(it).absolutePath }})")

    fun json(name: String): JSONObject = JSONObject(file(name).readText())
}

/** org.json values as the plain Kotlin values CanonicalJson writes. */
internal fun plain(value: Any?): Any? = when (value) {
    is JSONObject -> value.keys().asSequence().toList().associateWith { plain(value.get(it)) }
    is JSONArray -> (0 until value.length()).map { plain(value.get(it)) }
    is BigDecimal -> if (value.stripTrailingZeros().scale() <= 0) value.toLong() else value.toDouble()
    is Float -> value.toString().toDouble()
    JSONObject.NULL -> null
    else -> value
}

internal fun keyPairOf(scalarHex: String, publicX963: ByteArray): KeyPair =
    KeyPair(P256.publicKey(publicX963), P256.privateKey(Bytes.fromHex(scalarHex)))

internal fun verifyP1363(publicX963: ByteArray, message: ByteArray, sig: ByteArray): Boolean =
    Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(P256.publicKey(publicX963))
        update(message)
        verify(sig)
    }

internal fun signDer(privateKey: PrivateKey, message: ByteArray): ByteArray =
    Signature.getInstance("SHA256withECDSA").run {
        initSign(privateKey)
        update(message)
        sign()
    }

/** Opens a tqe1 envelope with the report key's private scalar, as Touchque's server does. */
internal fun openEnvelope(tqe1: String, reportScalarHex: String): String {
    val parts = tqe1.split('.')
    require(parts.size == 5 && parts[0] == "tqe1")
    val epk = Bytes.fromB64url(parts[2])
    val shared = KeyAgreement.getInstance("ECDH").run {
        init(P256.privateKey(Bytes.fromHex(reportScalarHex)) as ECPrivateKey)
        doPhase(P256.publicKey(epk), true)
        generateSecret()
    }
    val key = Hkdf.derive(shared, epk, "touchque-device-report:v1".toByteArray(), 32)
    return Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, Bytes.fromB64url(parts[3])))
        updateAAD("tqe1.${parts[1]}".toByteArray())
        String(doFinal(Bytes.fromB64url(parts[4])), Charsets.UTF_8)
    }
}

/** A software P-256 key standing in for the Keystore. */
internal fun softwareKeyPair(): KeyPair = java.security.KeyPairGenerator.getInstance("EC").run {
    initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

@Suppress("unused")
private val keyFactory = KeyFactory.getInstance("EC")
