package com.touchque.devicerisk.internal

import java.io.File
import java.io.StringReader
import java.io.StringWriter
import java.nio.file.NoSuchFileException
import java.util.Properties

/**
 * What the SDK remembers about the seal key's attestation. Tags are
 * "<key thumbprint>|<apiBase>|<siteKey>", so another workspace or API base
 * attests again. Times are milliseconds.
 */
internal data class AttestState(
    /** The key and workspace Touchque answered attested:true for. */
    val attestedFor: String? = null,
    /** The key and workspace whose attest completed (an HTTP 200, attested or not). */
    val completedFor: String? = null,
    /** The build (fingerprint and security patch) when that attest completed: an OS update tests an unattested key again. */
    val completedBuild: String? = null,
    /** No new attest before this time, after attested:false or a refused attest. */
    val backoffUntil: Long = 0,
    /** No attest call before this time, from Retry-After. */
    val retryAfterUntil: Long = 0,
    /** No attest before this time, after a failure that may pass (network, a 5xx, the Keystore). */
    val retryAt: Long = 0,
    /** Failures in a row that may pass: the next start, then 1 hour doubling to 1 day. */
    val failures: Int = 0,
    /** Keystore failures in a row that did not say they may pass. */
    val keystoreFailures: Int = 0,
    /** The Keystore could not make an attested key: reports carry attest_unavailable until an attest completes. */
    val attestUnavailable: Boolean = false,
    /** The Keystore cannot attest on this device (three failures in a row): tested again after an OS update or a week. */
    val attestUnsupported: Boolean = false,
    /** A new key could not become the current one (its pointer could not be written): no plain key either before retryAt. */
    val keyNotSaved: Boolean = false,
    /** The build that was current when attestUnsupported was set. */
    val unsupportedBuild: String? = null,
    /** When attestUnsupported is tested again on the same build. */
    val unsupportedUntil: Long = 0,
    /** The thumbprint of the current key while its signatures fail with errors that may pass. */
    val signFailingKey: String? = null,
    /** Reports in a row that key could not seal. */
    val signFailures: Int = 0,
    /** When that key first failed to seal. */
    val signFailingSince: Long = 0,
) {
    /** The thumbprints of the keys Touchque knows: the attested key and the key whose attest completed. */
    fun knownKeys(): Set<String> = setOfNotNull(attestedFor, completedFor).map { it.substringBefore('|') }.toSet()
}

internal interface StateStore {
    /** The saved state, or AttestState() when nothing was saved yet. Throws when the state cannot be read. */
    fun load(): AttestState

    fun save(state: AttestState)

    /** Loads, changes and saves the state in one step (no other load or save in between). */
    fun update(change: (AttestState) -> AttestState)
}

internal class MemoryStateStore(private var state: AttestState = AttestState()) : StateStore {
    @Synchronized
    override fun load() = state

    @Synchronized
    override fun save(state: AttestState) {
        this.state = state
    }

    @Synchronized
    override fun update(change: (AttestState) -> AttestState) {
        state = change(state)
    }
}

/**
 * A small properties file under noBackupFilesDir (never in a backup, never
 * restored onto another device). [folder] is resolved on first use, so making
 * the store touches no disk. It is written as the seal key's pointer is: a
 * temporary file flushed to the disk, renamed over the file in one atomic
 * step, then the folder flushed, so a power loss leaves the old state or the
 * new one. A file that cannot be read is an error, not an empty state: the
 * attest waits instead of replacing a key Touchque knows.
 */
internal class FileStateStore(
    private val folder: Lazy<File>,
    private val files: PointerFiles = DiskPointerFiles,
) : StateStore {
    private companion object {
        /** One lock for the whole process: a second configure makes a second store over the same file. */
        val LOCK = Any()
        const val NAME = "attest.properties"
    }

    private val dir get() = folder.value
    private val file get() = File(dir, NAME)

    override fun load(): AttestState = synchronized(LOCK) { read() }

    override fun save(state: AttestState): Unit = synchronized(LOCK) {
        runCatching { write(state) }
    }

    override fun update(change: (AttestState) -> AttestState): Unit = synchronized(LOCK) {
        write(change(read()))
    }

    private fun read(): AttestState {
        val text = try {
            files.read(file)
        } catch (e: NoSuchFileException) {
            return AttestState()
        }
        val p = Properties().apply { load(StringReader(text)) }
        return AttestState(
            attestedFor = p.getProperty("attestedFor"),
            completedFor = p.getProperty("completedFor"),
            completedBuild = p.getProperty("completedBuild"),
            backoffUntil = p.getProperty("backoffUntil")?.toLongOrNull() ?: 0,
            retryAfterUntil = p.getProperty("retryAfterUntil")?.toLongOrNull() ?: 0,
            retryAt = p.getProperty("retryAt")?.toLongOrNull() ?: 0,
            failures = p.getProperty("failures")?.toIntOrNull() ?: 0,
            keystoreFailures = p.getProperty("keystoreFailures")?.toIntOrNull() ?: 0,
            attestUnavailable = p.getProperty("attestUnavailable") == "true",
            attestUnsupported = p.getProperty("attestUnsupported") == "true",
            keyNotSaved = p.getProperty("keyNotSaved") == "true",
            unsupportedBuild = p.getProperty("unsupportedBuild"),
            unsupportedUntil = p.getProperty("unsupportedUntil")?.toLongOrNull() ?: 0,
            signFailingKey = p.getProperty("signFailingKey"),
            signFailures = p.getProperty("signFailures")?.toIntOrNull() ?: 0,
            signFailingSince = p.getProperty("signFailingSince")?.toLongOrNull() ?: 0,
        )
    }

    private fun write(state: AttestState) {
        val d = dir
        if (!d.isDirectory && d.mkdirs()) d.parentFile?.let { runCatching { files.syncFolder(it) } }
        val p = Properties()
        state.attestedFor?.let { p.setProperty("attestedFor", it) }
        state.completedFor?.let { p.setProperty("completedFor", it) }
        state.completedBuild?.let { p.setProperty("completedBuild", it) }
        p.setProperty("backoffUntil", state.backoffUntil.toString())
        p.setProperty("retryAfterUntil", state.retryAfterUntil.toString())
        p.setProperty("retryAt", state.retryAt.toString())
        p.setProperty("failures", state.failures.toString())
        p.setProperty("keystoreFailures", state.keystoreFailures.toString())
        p.setProperty("attestUnavailable", state.attestUnavailable.toString())
        p.setProperty("attestUnsupported", state.attestUnsupported.toString())
        p.setProperty("keyNotSaved", state.keyNotSaved.toString())
        state.unsupportedBuild?.let { p.setProperty("unsupportedBuild", it) }
        p.setProperty("unsupportedUntil", state.unsupportedUntil.toString())
        state.signFailingKey?.let { p.setProperty("signFailingKey", it) }
        p.setProperty("signFailures", state.signFailures.toString())
        p.setProperty("signFailingSince", state.signFailingSince.toString())
        val text = StringWriter().also { p.store(it, null) }.toString()
        val tmp = File(d, "$NAME.tmp")
        files.writeSynced(tmp, text)
        files.replace(tmp, file)
        runCatching { files.syncFolder(d) }
    }
}

/** The install id (sid): "tq2_<32 hex>", made once and kept under noBackupFilesDir ([folder] is resolved on first use). */
internal class SidStore(private val folder: Lazy<File>) {
    @Volatile private var cached: String? = null

    @Synchronized
    fun get(): String {
        cached?.let { return it }
        val file = runCatching { File(folder.value, "sid") }.getOrNull()
        val stored = file?.let { runCatching { it.readText().trim() }.getOrNull() }
        val sid = if (stored != null && Report.isSid(stored)) stored else Report.newSid().also { fresh ->
            runCatching {
                file!!.parentFile?.mkdirs()
                file.writeText(fresh)
            }
        }
        cached = sid
        return sid
    }
}
