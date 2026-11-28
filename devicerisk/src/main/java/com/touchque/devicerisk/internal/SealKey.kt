package com.touchque.devicerisk.internal

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.ProviderException
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** A new seal key: its public JWK and, when the Keystore attested it, the certificate chain (base64 DER, leaf first). */
internal class GeneratedKey(val jwk: P256.Jwk, val certChain: List<String>?)

/** A seal signature with the public key of the key that made it. */
internal class Signed(val jwk: P256.Jwk, val sigP1363: ByteArray)

/**
 * The report's seal key; the Android implementation is KeystoreSealKey, the
 * tests use fakes. There are two slots: the current key, which seals the
 * reports, and a new key that is made beside it and becomes the current one
 * only when [promote] is called. So a working key is never deleted before its
 * replacement is ready.
 */
internal interface KeyBackend {
    /** The current key's public JWK, or null when there is none. */
    fun current(): P256.Jwk?

    /**
     * Makes a new key beside the current one (an earlier new key that was
     * never promoted is replaced). With a challenge the key is attested
     * (Android key attestation). Throws (usually ProviderException) when the
     * Keystore cannot make the key.
     */
    fun generate(attestationChallenge: ByteArray?): GeneratedKey

    /** The key [generate] made becomes the current one; the old current key is deleted. */
    fun promote()

    /** Deletes the key [generate] made, when it was not promoted. */
    fun discard()

    /** Deletes the current key (it can no longer sign). */
    fun deleteCurrent()

    /** P1363 signature over SHA-256 of `message` by the current key, or null when there is none or it cannot sign. */
    fun sign(message: ByteArray): Signed?

    /** Whether a failure of [generate] may pass on its own (for example remote key provisioning not done yet). */
    fun isTransient(failure: Exception): Boolean
}

/**
 * The raw Android Keystore operations [KeystoreSealKey] needs, one alias at a
 * time. [AndroidKeystoreAliases] is the real Keystore; the JVM tests use an
 * in-memory store, so the slot logic is tested as it runs on a device.
 */
internal interface KeystoreAliases {
    fun contains(alias: String): Boolean

    fun delete(alias: String)

    /**
     * Makes a P-256 signing key under [alias] (in StrongBox when the device has
     * one, else the TEE), attested with [attestationChallenge] when it is not
     * null. Throws (usually ProviderException) when the Keystore cannot.
     */
    fun generate(alias: String, attestationChallenge: ByteArray?)

    /** The public JWK of the key under [alias], or null when there is none. */
    fun publicJwk(alias: String): P256.Jwk?

    /** The certificate chain of the key under [alias] (base64 DER, leaf first), or null. */
    fun certificateChain(alias: String): List<String>?

    /** P1363 signature over SHA-256 of [message] by the key under [alias], or null when there is no key. */
    fun sign(alias: String, message: ByteArray): Signed?
}

/** [KeystoreAliases] in the Android Keystore. */
internal object AndroidKeystoreAliases : KeystoreAliases {
    private fun keyStore(): KeyStore = KeyStore.getInstance(KeystoreSealKey.KEYSTORE).apply { load(null) }

    override fun contains(alias: String): Boolean = keyStore().containsAlias(alias)

    override fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }

    override fun generate(alias: String, attestationChallenge: ByteArray?) {
        var made = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            made = try {
                StrongBoxSealKey.generate(alias, attestationChallenge)
                true
            } catch (e: ProviderException) {
                // StrongBoxUnavailableException, or a StrongBox that cannot make this key: the TEE.
                runCatching { keyStore().deleteEntry(alias) }
                false
            }
        }
        if (!made) {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KeystoreSealKey.KEYSTORE).run {
                initialize(KeystoreSealKey.spec(alias, attestationChallenge).build())
                generateKeyPair()
            }
        }
    }

    override fun publicJwk(alias: String): P256.Jwk? =
        (keyStore().getCertificate(alias)?.publicKey as? ECPublicKey)?.let(P256::jwk)

    override fun certificateChain(alias: String): List<String>? =
        keyStore().getCertificateChain(alias)?.map { Bytes.b64(it.encoded) }

    override fun sign(alias: String, message: ByteArray): Signed? {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(entry.privateKey)
            update(message)
            sign()
        }
        return Signed(P256.jwk(entry.certificate.publicKey as ECPublicKey), P256.derToP1363(der))
    }
}

/**
 * The seal key in the Android Keystore: P-256, signing only, no user
 * authentication, in StrongBox when the device has one (else the TEE). It
 * never leaves the Keystore and is not part of backups. The two slots are two
 * aliases; a small file in [folder] (noBackupFilesDir) names the current one.
 */
internal class KeystoreSealKey(
    private val folder: Lazy<File>,
    private val aliases: KeystoreAliases = AndroidKeystoreAliases,
) : KeyBackend {
    private val pointer get() = File(folder.value, POINTER)

    /**
     * The current alias comes only from the pointer: the alias it names, whether
     * or not that key exists; without a pointer (a fresh install, or a key made
     * before the pointer existed) or with one that cannot be read, [ALIAS].
     * Never from which keys exist: a key in the other slot is a new key that
     * was not promoted (or an old one left by a promote cut short), so it never
     * seals and the next [generate] replaces it.
     */
    private fun currentAlias(): String =
        runCatching { pointer.readText().trim() }.getOrNull()?.takeIf { it == ALIAS || it == ALIAS_NEXT } ?: ALIAS

    private fun otherAlias(alias: String) = if (alias == ALIAS) ALIAS_NEXT else ALIAS

    @Synchronized
    override fun current(): P256.Jwk? = runCatching { aliases.publicJwk(currentAlias()) }.getOrNull()

    @Synchronized
    override fun generate(attestationChallenge: ByteArray?): GeneratedKey {
        val alias = otherAlias(currentAlias())
        runCatching { aliases.delete(alias) }
        aliases.generate(alias, attestationChallenge)
        val jwk = checkNotNull(aliases.publicJwk(alias)) { "the new key has no certificate" }
        val chain = if (attestationChallenge == null) null else runCatching {
            aliases.certificateChain(alias)?.takeIf { it.size >= 2 }
        }.getOrNull()
        return GeneratedKey(jwk, chain)
    }

    @Synchronized
    override fun promote() {
        val old = currentAlias()
        val next = otherAlias(old)
        check(aliases.contains(next)) { "no new key" }
        // The pointer first: if the process dies here, the new key is the current one and the old one a spare.
        val dir = folder.value
        dir.mkdirs()
        val tmp = File(dir, "$POINTER.tmp")
        tmp.writeText(next)
        if (!tmp.renameTo(pointer)) {
            pointer.delete()
            check(tmp.renameTo(pointer)) { "the key pointer could not be written" }
        }
        runCatching { aliases.delete(old) }
    }

    @Synchronized
    override fun discard() {
        runCatching { aliases.delete(otherAlias(currentAlias())) }
    }

    @Synchronized
    override fun deleteCurrent() {
        runCatching { aliases.delete(currentAlias()) }
    }

    @Synchronized
    override fun sign(message: ByteArray): Signed? = runCatching { aliases.sign(currentAlias(), message) }.getOrNull()

    override fun isTransient(failure: Exception): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && KeystoreFailures.isTransient(failure)

    internal companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "touchque_device_risk_seal_v1"
        const val ALIAS_NEXT = "touchque_device_risk_seal_v1_next"
        const val POINTER = "seal-alias"

        fun spec(alias: String, attestationChallenge: ByteArray?): KeyGenParameterSpec.Builder =
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .apply { attestationChallenge?.let { setAttestationChallenge(it) } }
    }
}

/** StrongBox exists from Android 9 (API 28). */
@RequiresApi(Build.VERSION_CODES.P)
internal object StrongBoxSealKey {
    fun generate(alias: String, attestationChallenge: ByteArray?) {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KeystoreSealKey.KEYSTORE).run {
            initialize(KeystoreSealKey.spec(alias, attestationChallenge).setIsStrongBoxBacked(true).build())
            generateKeyPair()
        }
    }
}

/**
 * The Keystore wraps its own errors in ProviderException ("Failed to generate
 * key pair"). From Android 13 the cause, android.security.KeyStoreException,
 * says whether the failure may pass (for example attestation keys not
 * provisioned yet); from Android 14 it also gives a retry policy.
 */
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
internal object KeystoreFailures {
    fun isTransient(failure: Throwable): Boolean =
        generateSequence(failure) { it.cause }.take(8).filterIsInstance<android.security.KeyStoreException>().any { e ->
            e.isTransientFailure || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && RetryPolicy.retries(e))
        }
}

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal object RetryPolicy {
    fun retries(e: android.security.KeyStoreException) = e.retryPolicy != android.security.KeyStoreException.RETRY_NEVER
}
