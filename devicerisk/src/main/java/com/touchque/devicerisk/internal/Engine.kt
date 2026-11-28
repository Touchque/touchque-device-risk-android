package com.touchque.devicerisk.internal

import com.touchque.devicerisk.BuildConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException

/** The result of one identify, before the public API maps it. */
internal data class EngineIdentification(val requestId: String, val visitorId: String, val confidence: Double)

/**
 * One configured workspace: the seal key's warm-up (challenge, key, attest at
 * once) and identify (challenge, report, seal, envelope, POST).
 *
 * Attest rules (contract section 9, with the 1.0.0 review fixes):
 * - The first key becomes the seal key at once. A later attested key is made
 *   beside the current one, and replaces it only when Touchque answers
 *   attested:true, or when the current key never completed an attest. So a key
 *   that Touchque already knows is never thrown away for a key it rejects.
 * - attested:false keeps the key. It is tested again (with a new key) only
 *   after an OS update or when Touchque answers attest:"needed", at most once
 *   a day.
 * - An attest that fails on the network, with a 5xx or with
 *   attest_unchallenged is retried once at once, with a fresh challenge and a
 *   fresh key never used in a report. After that, failures that may pass wait
 *   for the next start, then 1 hour doubling to 1 day. 429 honours Retry-After
 *   and is not a failure.
 * - A Keystore failure while making the attested key: a sealed key without
 *   attestation, reports flagged attest_unavailable, and a retry on the same
 *   back-off. Only three failures in a row that do not say they may pass mark
 *   the device as unable to attest, and that is tested again after an OS
 *   update or a week.
 * - attest:"needed" makes a new key only after a completed attest (HTTP 200) of the current key.
 * - A key that can no longer sign is replaced, and the replacement attested.
 */
internal class Engine(
    val siteKey: String,
    val apiBase: String,
    private val api: Api,
    private val keys: KeyBackend,
    private val state: StateStore,
    private val env: Environment,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val reportKey: ReportKey = ReportKey.PRODUCTION,
    private val version: String = BuildConfig.SDK_VERSION,
) {
    private val attestLock = Mutex()
    private val keyReady = CompletableDeferred<Unit>()
    private val workspace = "$apiBase|$siteKey"

    private fun tag(jwk: P256.Jwk) = "${jwk.thumbprint}|$workspace"

    /** The warm-up, in the background: the key is ready as soon as it exists (the attest goes on). */
    fun start(): Job = scope.launch(io) {
        try {
            prepare(needed = false)
        } finally {
            keyReady.complete(Unit)
        }
    }

    internal suspend fun prepare(needed: Boolean) = attestLock.withLock {
        try {
            prepareLocked(needed)
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            // A Keystore or storage failure: no attest this time; identify sends what it can.
        }
    }

    private suspend fun prepareLocked(needed: Boolean) {
        val now = env.nowMs()
        val build = env.buildId
        val s = state.load()
        val current = runCatching { keys.current() }.getOrNull()
        if (current != null) keyReady.complete(Unit)
        if (s.attestUnsupported && s.unsupportedBuild == build && now < s.unsupportedUntil) {
            if (current == null) plainKey()
            return
        }
        val t = current?.let(::tag)
        val completed = t != null && s.completedFor == t
        if (needed) {
            // Touchque has no attested key for the current one: only after a completed attest of it.
            if (!completed) return
        } else {
            if (t != null && s.attestedFor == t) return
            // attested:false keeps the key; an OS update tests the device again.
            if (completed && s.completedBuild == build) return
        }
        if (now < s.backoffUntil || now < s.retryAfterUntil || now < s.retryAt) {
            if (current == null) plainKey()
            return
        }
        attest(currentCompleted = completed)
    }

    /** A sealed key that is never attested (no challenge, so no certificate chain), as the current key. */
    private fun plainKey() {
        runCatching {
            keys.generate(null)
            keys.promote()
        }
        keyReady.complete(Unit)
    }

    private suspend fun attest(currentCompleted: Boolean) {
        for (attempt in 1..2) {
            val last = attempt == 2
            val challenge = try {
                net { api.challenge(NET_TIMEOUT_MS) }
            } catch (e: IOException) {
                if (!last) continue
                mayPass()
                ensureKey()
                return
            } catch (e: ApiStatusException) {
                if (e.status == 429) retryAfter(e) else mayPass()
                ensureKey()
                return
            }
            val hadKey = runCatching { keys.current() }.getOrNull() != null
            val generated = try {
                keys.generate(Report.attestChallenge(siteKey, challenge))
            } catch (e: Exception) {
                keystoreFailed(e)
                ensureKey()
                return
            }
            // The first key seals at once; a later one waits for the answer.
            val promoted = !hadKey
            if (promoted) {
                keys.promote()
                keyReady.complete(Unit)
            }
            val chain = generated.certChain
            if (chain == null || !chainFits(chain)) {
                // A key without a chain Touchque can read: the Keystore cannot attest it.
                if (!promoted) keys.discard()
                keystoreFailed(null)
                return
            }
            val answer = try {
                net { api.attest(challenge, chain, NET_TIMEOUT_MS) }
            } catch (e: IOException) {
                if (!promoted) keys.discard()
                if (!last) continue
                mayPass()
                return
            } catch (e: ApiStatusException) {
                if (!promoted) keys.discard()
                when {
                    e.status == 429 -> retryAfter(e)
                    (e.code == "attest_unchallenged" || e.status >= 500) && !last -> continue
                    e.code == "attest_unchallenged" || e.status >= 500 -> mayPass()
                    else -> state.save(state.load().copy(backoffUntil = env.nowMs() + DAY_MS))
                }
                return
            }
            completed(generated, answer, promoted, currentCompleted)
            return
        }
    }

    /** An attest that completed (HTTP 200): keep or replace the key, and remember the answer. */
    private fun completed(generated: GeneratedKey, answer: AttestAnswer, promoted: Boolean, currentCompleted: Boolean) {
        val now = env.nowMs()
        val s = state.load()
        val cleared = s.copy(
            retryAt = 0, failures = 0, keystoreFailures = 0, attestUnavailable = false,
            attestUnsupported = false, unsupportedBuild = null, unsupportedUntil = 0,
            backoffUntil = if (answer.attested) 0 else now + DAY_MS,
        )
        val replace = promoted || answer.attested || !currentCompleted
        if (!replace) {
            // Touchque rejected the new key: the current one, which it already knows, stays.
            keys.discard()
            state.save(cleared.copy(completedBuild = env.buildId))
            return
        }
        if (!promoted) keys.promote()
        val t = tag(generated.jwk)
        state.save(cleared.copy(attestedFor = if (answer.attested) t else null, completedFor = t, completedBuild = env.buildId))
    }

    /** A failure that may pass: the next start tries again, then 1 hour doubling to 1 day. */
    private fun mayPass() {
        val s = state.load()
        val n = s.failures + 1
        state.save(s.copy(failures = n, retryAt = env.nowMs() + backoff(n)))
    }

    /** The Keystore could not make an attested key ([failure] null: it made one without a usable chain). */
    private fun keystoreFailed(failure: Exception?) {
        val transient = failure != null && runCatching { keys.isTransient(failure) }.getOrDefault(false)
        val now = env.nowMs()
        val s = state.load().copy(attestUnavailable = true)
        if (transient) {
            val n = s.failures + 1
            state.save(s.copy(failures = n, retryAt = now + backoff(n)))
            return
        }
        val n = s.keystoreFailures + 1
        if (s.attestUnsupported || n >= UNSUPPORTED_AFTER) {
            state.save(s.copy(attestUnsupported = true, unsupportedBuild = env.buildId, unsupportedUntil = now + WEEK_MS, keystoreFailures = 0))
        } else {
            state.save(s.copy(keystoreFailures = n, retryAt = now + backoff(n)))
        }
    }

    private fun ensureKey() {
        if (runCatching { keys.current() }.getOrNull() == null) plainKey()
    }

    private fun retryAfter(e: ApiStatusException) {
        state.save(state.load().copy(retryAfterUntil = env.nowMs() + (e.retryAfterMs ?: DEFAULT_RETRY_AFTER_MS)))
    }

    /** What the server accepts for certChain: 2 to 6 entries, each at most 4096 characters, 14000 in all. */
    private fun chainFits(chain: List<String>) =
        chain.size in 2..6 && chain.all { it.length <= 4096 } && chain.sumOf { it.length } <= 14_000

    /**
     * A blocking call on [io], not a child of the caller: a cancelled or
     * timed-out caller returns at once (a socket read does not answer
     * Thread.interrupt, so the call is left to end on its own timeouts), and
     * its failure reaches only the caller that awaits it.
     */
    private fun <T> background(block: () -> T): Deferred<T> {
        val result = CompletableDeferred<T>()
        scope.launch(io) {
            try {
                result.complete(block())
            } catch (e: Throwable) {
                result.completeExceptionally(e)
            }
        }
        return result
    }

    private suspend fun <T> net(block: () -> T): T = background(block).await()

    /**
     * Replaces a current key that cannot sign with a new plain key (attested
     * afterwards by [prepare]). Signs twice first: one failure is not enough.
     */
    private suspend fun repairKey() = attestLock.withLock {
        runCatching {
            if (keys.current() != null && keys.sign(PROBE) == null && keys.sign(PROBE) == null) {
                keys.deleteCurrent()
                keys.generate(null)
                keys.promote()
            }
        }
    }

    /**
     * One identification. The caller bounds the whole call with timeoutMs.
     * Without a challenge there is no report (as on iOS): the challenge's
     * failure is thrown. The key is waited for at most half the time, else the
     * report goes unsealed with key_pending. Runs on [io]: the Keystore, the
     * install id file and the device reads never block the caller's thread
     * (often the main thread).
     */
    suspend fun identify(purpose: String, timeoutMs: Long): EngineIdentification = withContext(io) {
        val started = System.nanoTime()
        fun elapsedMs() = (System.nanoTime() - started) / 1_000_000
        fun remaining(): Int = (timeoutMs - elapsedMs()).coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        val challenge = background { api.challenge(remaining()) }
        withTimeoutOrNull(timeoutMs / 2) { keyReady.await() }
        val ch = challenge.await()

        val s = state.load()
        val base = Flags.compute(env.probe(), keyPending = false)
        val iat = env.nowMs() / 1000
        val nonce = Report.newNonce()
        val aud = Report.aud(env.packageName)
        val traits = env.traits()
        val aid = Report.aidOf(env.androidId())
        val sid = env.sid()
        fun bodyOf(keyPending: Boolean, attestUnavailable: Boolean): String {
            val flags = base + listOfNotNull("key_pending".takeIf { keyPending }, "attest_unavailable".takeIf { attestUnavailable })
            fun write(t: Traits) = CanonicalJson.write(Report.body(purpose, env.packageName, iat, nonce, sid, aid, ch, version, t, flags, elapsedMs()))
            val text = write(traits)
            return if (text.length > Report.MAX_BODY_CHARS) write(traits.copy(languages = traits.languages.take(1))) else text
        }
        fun unavailableFor(jwk: P256.Jwk?) = s.attestUnavailable && (jwk == null || s.attestedFor != tag(jwk))

        var signed: Signed? = null
        var bodyText: String? = null
        var key = runCatching { keys.current() }.getOrNull()
        var repaired = false
        var repairPending = false
        while (key != null) {
            val text = bodyOf(keyPending = false, attestUnavailable = unavailableFor(key))
            val message = Report.sealMessage(aud, iat, nonce, text).toByteArray(Charsets.UTF_8)
            val sig = keys.sign(message) ?: keys.sign(message)
            if (sig != null) {
                signed = sig
                bodyText = text
                break
            }
            if (repaired) break
            // The key exists but cannot sign (for example after a Keystore reset): a new one, within the time left.
            repaired = true
            repairPending = withTimeoutOrNull((timeoutMs / 2 - elapsedMs()).coerceAtLeast(1)) { repairKey() } == null
            key = runCatching { keys.current() }.getOrNull()
        }
        val sealedBody = bodyText
        val text = sealedBody ?: bodyOf(keyPending = true, attestUnavailable = unavailableFor(null))
        val seal = signed?.let { Report.seal(it.jwk, aud, iat, nonce, it.sigP1363) }
        val envelope = Envelope.seal(Report.json(text, seal), reportKey)

        val answer = net { api.identify(envelope, remaining()) }
        when {
            repaired -> scope.launch(io) {
                if (repairPending) repairKey()
                prepare(needed = false)
            }
            answer.attestNeeded && signed != null -> scope.launch(io) { prepare(needed = true) }
        }
        EngineIdentification(answer.requestId, answer.visitorId, answer.confidence)
    }

    internal companion object {
        const val NET_TIMEOUT_MS = 10_000
        const val HOUR_MS = 60L * 60 * 1000
        const val DAY_MS = 24 * HOUR_MS
        const val WEEK_MS = 7 * DAY_MS
        const val DEFAULT_RETRY_AFTER_MS = 60_000L
        const val UNSUPPORTED_AFTER = 3
        private val PROBE = "touchque-device-risk:sign-check".toByteArray(Charsets.UTF_8)

        /** The wait after [n] failures in a row: none (the next start), then 1 hour doubling, at most 1 day. */
        fun backoff(n: Int): Long = if (n <= 1) 0 else minOf(HOUR_MS shl minOf(n - 2, 5), DAY_MS)
    }
}
