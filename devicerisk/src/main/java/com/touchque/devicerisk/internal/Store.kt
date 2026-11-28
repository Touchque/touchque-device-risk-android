package com.touchque.devicerisk.internal

import java.io.File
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
    /** The build that was current when attestUnsupported was set. */
    val unsupportedBuild: String? = null,
    /** When attestUnsupported is tested again on the same build. */
    val unsupportedUntil: Long = 0,
)

internal interface StateStore {
    fun load(): AttestState
    fun save(state: AttestState)
}

internal class MemoryStateStore(private var state: AttestState = AttestState()) : StateStore {
    override fun load() = state
    override fun save(state: AttestState) {
        this.state = state
    }
}

/**
 * A small properties file under noBackupFilesDir (never in a backup, never
 * restored onto another device). [folder] is resolved on first use, so making
 * the store touches no disk.
 */
internal class FileStateStore(private val folder: Lazy<File>) : StateStore {
    private val dir get() = folder.value
    private val file get() = File(dir, "attest.properties")

    @Synchronized
    override fun load(): AttestState = runCatching {
        if (!file.exists()) return AttestState()
        val p = Properties().apply { file.inputStream().use { load(it) } }
        AttestState(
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
            unsupportedBuild = p.getProperty("unsupportedBuild"),
            unsupportedUntil = p.getProperty("unsupportedUntil")?.toLongOrNull() ?: 0,
        )
    }.getOrDefault(AttestState())

    @Synchronized
    override fun save(state: AttestState) {
        runCatching {
            dir.mkdirs()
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
            state.unsupportedBuild?.let { p.setProperty("unsupportedBuild", it) }
            p.setProperty("unsupportedUntil", state.unsupportedUntil.toString())
            val tmp = File(dir, "attest.properties.tmp")
            tmp.outputStream().use { p.store(it, null) }
            if (!tmp.renameTo(file)) {
                file.delete()
                tmp.renameTo(file)
            }
        }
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
