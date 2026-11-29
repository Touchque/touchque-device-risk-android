package com.touchque.devicerisk.internal

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.UnrecoverableKeyException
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
 *
 * "No key" and "cannot tell" are different answers: null means the current
 * slot has no key; a Keystore or storage error throws, so the caller never
 * makes, promotes or deletes a key on a guess.
 */
internal interface KeyBackend {
    /** The current key's public JWK, or null when the current slot has no key. Throws when the Keystore or the pointer cannot tell. */
    fun current(): P256.Jwk?

    /**
     * Makes a new key beside the current one (an earlier new key that was
     * never promoted is replaced). With a challenge the key is attested
     * (Android key attestation). Throws (usually ProviderException) when the
     * Keystore cannot make the key, or when it cannot tell which slot is the
     * current one.
     */
    fun generate(attestationChallenge: ByteArray?): GeneratedKey

    /**
     * The key [generate] made becomes the current one; the old current key is
     * deleted. Throws when there is no new key or it cannot become the current
     * one (the pointer cannot be written): both keys then stay as they were.
     */
    fun promote()

    /** Deletes the key [generate] made, when it was not promoted. Throws when it cannot tell which one that is. */
    fun discard()

    /** Deletes the current key (it can no longer sign). Throws when it cannot tell which one that is. */
    fun deleteCurrent()

    /**
     * P1363 signature over SHA-256 of `message` by the current key, or null
     * when the current slot has no key. Throws when the key cannot sign;
     * [isPermanent] says whether it ever will.
     */
    fun sign(message: ByteArray): Signed?

    /** Whether a failure of [generate] may pass on its own (for example remote key provisioning not done yet). */
    fun isTransient(failure: Exception): Boolean

    /** Whether a failure of [sign] says the current key can never sign again (not a busy or failing Keystore). */
    fun isPermanent(failure: Exception): Boolean
}

/**
 * The raw Android Keystore operations [KeystoreSealKey] needs, one alias at a
 * time. [AndroidKeystoreAliases] is the real Keystore; the JVM tests use an
 * in-memory store, so the slot logic is tested as it runs on a device. A
 * missing key is null or false; a Keystore error throws.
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

    /** When the key under [alias] was made (milliseconds), or null when the Keystore does not say. */
    fun creationDate(alias: String): Long?
}

/** The file operations of the seal key's pointer and of the attest state; the tests inject failures. */
internal interface PointerFiles {
    /** The text of [file]: NoSuchFileException when there is no such file, another IOException when it cannot be read. */
    fun read(file: File): String

    /** Writes [text] to [file], replacing what was there, and flushes it to the disk (fsync). */
    fun writeSynced(file: File, text: String)

    /** Renames [source] over [target] in one atomic step. */
    fun replace(source: File, target: File)

    /** Flushes [folder]'s entries (a rename in it) to the disk. */
    fun syncFolder(folder: File)
}

/** [PointerFiles] on the device's disk (java.nio.file, API 26). */
internal object DiskPointerFiles : PointerFiles {
    override fun read(file: File): String = String(Files.readAllBytes(file.toPath()), Charsets.UTF_8)

    override fun writeSynced(file: File, text: String) {
        FileOutputStream(file).use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
            out.fd.sync()
        }
    }

    override fun replace(source: File, target: File) {
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    override fun syncFolder(folder: File) {
        FileChannel.open(folder.toPath(), StandardOpenOption.READ).use { it.force(true) }
    }
}

/**
 * [KeystoreAliases] in the Android Keystore. getCertificate, containsAlias and
 * getCreationDate answer null or false on a Keystore error as on a missing
 * key; from Android 12 (keystore2) getKey throws on any error but a missing
 * key, so it tells the two apart. Before Android 12 the old Keystore answers a
 * failed call to its daemon (a daemon restart) as a missing key in getKey too:
 * there this rule cannot hold, and such a moment reads as an empty slot.
 */
internal object AndroidKeystoreAliases : KeystoreAliases {
    private fun keyStore(): KeyStore = KeyStore.getInstance(KeystoreSealKey.KEYSTORE).apply { load(null) }

    override fun contains(alias: String): Boolean = keyStore().let { it.containsAlias(alias) || it.getKey(alias, null) != null }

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

    override fun publicJwk(alias: String): P256.Jwk? {
        val store = keyStore()
        val cert = store.getCertificate(alias)
        if (cert == null) {
            if (store.getKey(alias, null) == null) return null
            throw KeyStoreException("the key has no certificate")
        }
        return P256.jwk(cert.publicKey as ECPublicKey)
    }

    override fun certificateChain(alias: String): List<String>? =
        keyStore().getCertificateChain(alias)?.map { Bytes.b64(it.encoded) }

    override fun sign(alias: String, message: ByteArray): Signed? {
        val store = keyStore()
        val key = store.getKey(alias, null) as? PrivateKey ?: return null
        val cert = store.getCertificate(alias) ?: throw KeyStoreException("the key has no certificate")
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(message)
            sign()
        }
        return Signed(P256.jwk(cert.publicKey as ECPublicKey), P256.derToP1363(der))
    }

    override fun creationDate(alias: String): Long? = keyStore().getCreationDate(alias)?.time
}

/**
 * The seal key in the Android Keystore: P-256, signing only, no user
 * authentication, in StrongBox when the device has one (else the TEE). It
 * never leaves the Keystore and is not part of backups. The two slots are two
 * aliases; a small file in [folder] (noBackupFilesDir) names the current one.
 *
 * Every slot read and write takes one lock for the whole process, so two
 * instances (a second configure) never interleave. The SDK is meant for one
 * process: two processes of one app would share the aliases and the pointer
 * without a common lock.
 */
internal class KeystoreSealKey(
    private val folder: Lazy<File>,
    private val aliases: KeystoreAliases = AndroidKeystoreAliases,
    private val files: PointerFiles = DiskPointerFiles,
    /** The thumbprints of the keys Touchque knows (the attest state's attested and completed keys); may throw. */
    private val known: () -> Set<String> = { emptySet() },
) : KeyBackend {
    private val pointer get() = File(folder.value, POINTER)

    /**
     * The current alias:
     * - no pointer file (a fresh install, or a key made before the pointer
     *   existed): [ALIAS];
     * - a pointer that names a slot: that slot, whether or not its key exists.
     *   A key in the other slot is a new key that was not promoted, or the old
     *   one, left by a promote whose delete failed or was cut short: it never
     *   seals and the next [generate] replaces it;
     * - a pointer that cannot be read now (for example too many open files):
     *   only the slot of the one key Touchque knows (see [known]); else this
     *   throws, so no key is made, promoted or deleted on a guess. The pointer
     *   is not written: the next read that works decides again;
     * - a pointer that was read but names neither slot (a write torn by a power
     *   loss before 1.0.1, when it was not yet written atomically): the keys
     *   decide, and the pointer is written again. No key: [ALIAS]; one key: its
     *   slot; both: the one Touchque knows, else the older one, else (the
     *   Keystore gives no date, or the same one) [ALIAS], so the seal key never
     *   stays stuck. A Keystore error throws.
     */
    private fun currentAlias(): String {
        val text = try {
            files.read(pointer)
        } catch (e: NoSuchFileException) {
            return ALIAS
        } catch (e: Exception) {
            return knownAlias() ?: throw IOException("the seal key pointer cannot be read", e)
        }
        text.trim().takeIf { it == ALIAS || it == ALIAS_NEXT }?.let { return it }
        val alias = aliasFromKeys()
        runCatching { writePointer(alias) }
        return alias
    }

    /** The slot of the one key Touchque knows, when exactly one slot holds such a key. */
    private fun knownAlias(): String? {
        val thumbprints = runCatching(known).getOrDefault(emptySet())
        if (thumbprints.isEmpty()) return null
        return listOf(ALIAS, ALIAS_NEXT).filter { aliases.publicJwk(it)?.thumbprint in thumbprints }.singleOrNull()
    }

    private fun aliasFromKeys(): String {
        val first = aliases.contains(ALIAS)
        val second = aliases.contains(ALIAS_NEXT)
        if (!first || !second) return if (second) ALIAS_NEXT else ALIAS
        knownAlias()?.let { return it }
        val firstMade = aliases.creationDate(ALIAS)
        val secondMade = aliases.creationDate(ALIAS_NEXT)
        if (firstMade == null || secondMade == null || firstMade == secondMade) return ALIAS
        return if (firstMade < secondMade) ALIAS else ALIAS_NEXT
    }

    private fun otherAlias(alias: String) = if (alias == ALIAS) ALIAS_NEXT else ALIAS

    /**
     * Writes the pointer so that it survives a power loss: a temporary file,
     * flushed to the disk, then renamed over the pointer in one atomic step,
     * then the folder flushed. A folder made here is flushed into its parent
     * first. The pointer is never deleted: if the write or the rename fails,
     * the old pointer stays and this throws. Returns whether the folder flushes
     * worked, that is whether the rename is surely on the disk.
     */
    private fun writePointer(alias: String): Boolean {
        val dir = folder.value
        var durable = true
        if (!dir.isDirectory && dir.mkdirs()) {
            durable = runCatching { dir.parentFile?.let(files::syncFolder) }.isSuccess
        }
        val tmp = File(dir, "$POINTER.tmp")
        files.writeSynced(tmp, alias)
        files.replace(tmp, pointer)
        return runCatching { files.syncFolder(dir) }.isSuccess && durable
    }

    override fun current(): P256.Jwk? = synchronized(LOCK) { aliases.publicJwk(currentAlias()) }

    override fun generate(attestationChallenge: ByteArray?): GeneratedKey = synchronized(LOCK) {
        val alias = otherAlias(currentAlias())
        // An earlier new key that was never promoted; making a key under the alias replaces it anyway.
        runCatching { aliases.delete(alias) }
        aliases.generate(alias, attestationChallenge)
        val jwk = checkNotNull(aliases.publicJwk(alias)) { "the new key has no certificate" }
        val chain = if (attestationChallenge == null) null else runCatching {
            aliases.certificateChain(alias)?.takeIf { it.size >= 2 }
        }.getOrNull()
        GeneratedKey(jwk, chain)
    }

    override fun promote(): Unit = synchronized(LOCK) {
        val old = currentAlias()
        val next = otherAlias(old)
        check(aliases.contains(next)) { "no new key" }
        // Until the rename, the old key is the current one; after it, the new one. Only then is the old key deleted,
        // and only when the rename is surely on the disk: else a power loss could undo the rename but not the delete.
        // An old key left behind never seals, and the next generate replaces it.
        if (writePointer(next)) runCatching { aliases.delete(old) }
    }

    override fun discard(): Unit = synchronized(LOCK) {
        aliases.delete(otherAlias(currentAlias()))
    }

    override fun deleteCurrent(): Unit = synchronized(LOCK) {
        aliases.delete(currentAlias())
    }

    override fun sign(message: ByteArray): Signed? = synchronized(LOCK) { aliases.sign(currentAlias(), message) }

    override fun isTransient(failure: Exception): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && KeystoreFailures.isTransient(failure)

    override fun isPermanent(failure: Exception): Boolean = SignFailures.isPermanent(failure)

    internal companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "touchque_device_risk_seal_v1"
        const val ALIAS_NEXT = "touchque_device_risk_seal_v1_next"
        const val POINTER = "seal-alias"

        /** The one lock of every slot read and write in this process. */
        private val LOCK = Any()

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
 * Whether a signing failure means the key can never sign again: the Keystore
 * invalidated it for good (KeyPermanentlyInvalidatedException). From Android
 * 13 the Keystore's own error decides when it is there: the key is gone or
 * corrupted, and the error does not say it may pass. On Android 8 to 11 an
 * UnrecoverableKeyException (the old Keystore cannot load the key) counts too;
 * on Android 12 (API 31-32) it does not, as keystore2 wraps every error but a
 * missing key in it there, a system error included. Anything else (a busy
 * Keystore, a system error, no free StrongBox operation) may pass, and the key
 * is kept; Engine replaces a key that keeps failing for a day anyway.
 */
internal object SignFailures {
    fun isPermanent(failure: Throwable, sdk: Int = Build.VERSION.SDK_INT): Boolean {
        val chain = generateSequence(failure) { it.cause }.take(8).toList()
        if (chain.any { it is KeyPermanentlyInvalidatedException }) return true
        if (sdk >= Build.VERSION_CODES.TIRAMISU && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            KeystoreFailures.isPermanent(chain)?.let { return it }
        }
        if (sdk >= Build.VERSION_CODES.S) return false
        return chain.any { it is UnrecoverableKeyException }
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
    private fun transient(e: android.security.KeyStoreException) =
        e.isTransientFailure || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && RetryPolicy.retries(e))

    fun isTransient(failure: Throwable): Boolean =
        generateSequence(failure) { it.cause }.take(8).filterIsInstance<android.security.KeyStoreException>().any(::transient)

    /** Whether the Keystore's own error in [chain] says the key is gone for good; null when there is none. */
    fun isPermanent(chain: List<Throwable>): Boolean? {
        val e = chain.filterIsInstance<android.security.KeyStoreException>().firstOrNull() ?: return null
        return !transient(e) && e.numericErrorCode in setOf(
            android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST,
            android.security.KeyStoreException.ERROR_KEY_CORRUPTED,
        )
    }
}

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal object RetryPolicy {
    fun retries(e: android.security.KeyStoreException) = e.retryPolicy != android.security.KeyStoreException.RETRY_NEVER
}
