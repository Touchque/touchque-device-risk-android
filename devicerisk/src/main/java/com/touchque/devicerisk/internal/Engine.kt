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
 * - A key that can no longer sign is replaced, and the replacement attested:
 *   at once when two signatures in a row fail for good (the Keystore
 *   invalidated or lost the key). An error that may pass (a busy Keystore)
 *   never replaces it at once; only a key that still could not seal three
 *   reports in a row over at least a day is replaced (a Keystore that does
 *   not say the key is gone for good, for example before Android 13).
 * - When the Keystore, the key pointer or the attest state cannot tell
 *   whether there is a key or what Touchque knows, no key is made, promoted or
 *   deleted: the attest waits for a later start and reports go unsealed with
 *   key_pending meanwhile.
 * - When a new key cannot become the current one (its pointer cannot be
 *   written), the key is dropped and the attest waits on the same back-off;
 *   no plain key is made either until then.
 *
 * The key work (warm-up, attest, repair) of every engine in the process runs
 * under one lock, and configure retires the engine it replaces, so a second
 * configure never interleaves with the first engine's key work (work already
 * started finishes first). A key that exists is ready at once all the same:
 * identify never waits for another engine's attest. The SDK is meant for one
 * process.
 *
 * identify runs outside that lock and records sign failures in the same attest
 * state, so every change of the state is one atomic [StateStore.update] or
 * [StateStore.tryUpdate] (never a load and a later save), decided on the
 * state it is given: the key work's changes are best effort
 * ([StateStore.tryUpdate]: a failed write is swallowed), identify counts a
 * sign failure with [StateStore.update] and resets the record after a good
 * signature with [StateStore.tryUpdate] (nothing written without one). Lock
 * order: [KEY_WORK], then the Keystore's lock, then the state store's lock;
 * a state change never calls the Keystore or the network and never suspends.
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
    @Volatile
    private var retired = false
    private val keyReady = CompletableDeferred<Unit>()
    private val workspace = "$apiBase|$siteKey"

    private fun tag(jwk: P256.Jwk) = "${jwk.thumbprint}|$workspace"

    /** Another configure replaced this engine: it starts no more key work (identify still runs). */
    fun retire() {
        retired = true
    }

    /** The warm-up, in the background: the key is ready as soon as it exists (the attest goes on). */
    fun start(): Job = scope.launch(io) {
        try {
            // Before the key work lock, which another engine's attest may hold for its network calls.
            if (runCatching { keys.current() }.getOrNull() != null) keyReady.complete(Unit)
            prepare(needed = false)
        } finally {
            keyReady.complete(Unit)
        }
    }

    internal suspend fun prepare(needed: Boolean) = KEY_WORK.withLock {
        if (retired) return@withLock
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
        val current = try {
            keys.current()
        } catch (e: Exception) {
            // The Keystore or the pointer cannot tell whether there is a key: nothing is made or replaced on a guess.
            mayPass()
            return
        }
        if (current != null) keyReady.complete(Unit)
        // A state that cannot be read throws: no attest on a guess of what Touchque knows.
        val s = state.load()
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
        attest(hadKey = current != null, currentCompleted = completed)
    }

    /**
     * A sealed key that is never attested (no challenge, so no certificate
     * chain), as the current key; called only when the current slot is known
     * to be empty. Not while a key that could not be saved waits for its back-off.
     */
    private fun plainKey() {
        val s = state.load()
        if (!(s.keyNotSaved && env.nowMs() < s.retryAt)) {
            val made = runCatching { keys.generate(null) }.isSuccess
            if (made) promoteNew()
        }
        keyReady.complete(Unit)
    }

    /**
     * The key [KeyBackend.generate] made becomes the current one. When it
     * cannot (its pointer cannot be written), it is dropped, the current key
     * (if any) stays, and the next try waits on the back-off: false.
     * [readBefore]: see [StateStore.tryUpdate].
     */
    private fun promoteNew(readBefore: AttestState? = null): Boolean {
        try {
            keys.promote()
        } catch (e: Exception) {
            discardNew()
            val now = env.nowMs()
            state.tryUpdate(readBefore) { s ->
                val n = s.failures + 1
                s.copy(failures = n, retryAt = now + backoff(n), keyNotSaved = true)
            }
            return false
        }
        state.tryUpdate(readBefore) { s -> if (s.keyNotSaved) s.copy(keyNotSaved = false) else s }
        return true
    }

    /** Drops a new key that was not promoted; one left behind never seals, and the next generate replaces it. */
    private fun discardNew() {
        runCatching { keys.discard() }
    }

    /** [hadKey]: the current slot held a key when the attest was decided (never read again here). */
    private suspend fun attest(hadKey: Boolean, currentCompleted: Boolean) {
        var hasCurrent = hadKey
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
            val generated = try {
                keys.generate(Report.attestChallenge(siteKey, challenge))
            } catch (e: Exception) {
                keystoreFailed(e)
                ensureKey()
                return
            }
            // The first key seals at once; a later one waits for the answer.
            val promoted = !hasCurrent
            if (promoted) {
                if (!promoteNew()) return
                hasCurrent = true
                keyReady.complete(Unit)
            }
            val chain = generated.certChain
            if (chain == null || !chainFits(chain)) {
                // A key without a chain Touchque can read: the Keystore cannot attest it.
                if (!promoted) discardNew()
                keystoreFailed(null)
                return
            }
            val answer = try {
                net { api.attest(challenge, chain, NET_TIMEOUT_MS) }
            } catch (e: IOException) {
                if (!promoted) discardNew()
                if (!last) continue
                mayPass()
                return
            } catch (e: ApiStatusException) {
                if (!promoted) discardNew()
                when {
                    e.status == 429 -> retryAfter(e)
                    (e.code == "attest_unchallenged" || e.status >= 500) && !last -> continue
                    e.code == "attest_unchallenged" || e.status >= 500 -> mayPass()
                    else -> {
                        val until = env.nowMs() + DAY_MS
                        state.tryUpdate { it.copy(backoffUntil = until) }
                    }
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
        val build = env.buildId
        // A state that cannot be read throws here, before any key is dropped or promoted. Each change below is made to
        // the state as it is at its write; when the state cannot be read again there, to this one, so the answer is
        // still recorded (as 1.0.1 did for completed()'s own writes; 1.0.1 dropped the answer when promoteNew could
        // not read the state again).
        val read = state.load()
        fun cleared(s: AttestState) = s.copy(
            retryAt = 0, failures = 0, keystoreFailures = 0, attestUnavailable = false, keyNotSaved = false,
            attestUnsupported = false, unsupportedBuild = null, unsupportedUntil = 0,
            backoffUntil = if (answer.attested) 0 else now + DAY_MS,
        )
        val replace = promoted || answer.attested || !currentCompleted
        if (!replace) {
            // Touchque rejected the new key: the current one, which it already knows, stays.
            discardNew()
            state.tryUpdate(read) { cleared(it).copy(completedBuild = build) }
            return
        }
        // The answer is about the new key: it counts only once that key is the current one.
        if (!promoted && !promoteNew(read)) return
        val t = tag(generated.jwk)
        state.tryUpdate(read) { cleared(it).copy(attestedFor = if (answer.attested) t else null, completedFor = t, completedBuild = build) }
    }

    /** A failure that may pass: the next start tries again, then 1 hour doubling to 1 day. */
    private fun mayPass() {
        val now = env.nowMs()
        state.tryUpdate { s ->
            val n = s.failures + 1
            s.copy(failures = n, retryAt = now + backoff(n))
        }
    }

    /** The Keystore could not make an attested key ([failure] null: it made one without a usable chain). */
    private fun keystoreFailed(failure: Exception?) {
        val transient = failure != null && runCatching { keys.isTransient(failure) }.getOrDefault(false)
        val now = env.nowMs()
        val build = env.buildId
        state.tryUpdate { loaded ->
            val s = loaded.copy(attestUnavailable = true)
            if (transient) {
                val n = s.failures + 1
                return@tryUpdate s.copy(failures = n, retryAt = now + backoff(n))
            }
            val n = s.keystoreFailures + 1
            if (s.attestUnsupported || n >= UNSUPPORTED_AFTER) {
                s.copy(attestUnsupported = true, unsupportedBuild = build, unsupportedUntil = now + WEEK_MS, keystoreFailures = 0)
            } else {
                s.copy(keystoreFailures = n, retryAt = now + backoff(n))
            }
        }
    }

    /** A plain key when the current slot is known to be empty (a Keystore error is not an empty slot). */
    private fun ensureKey() {
        val empty = try {
            keys.current() == null
        } catch (e: Exception) {
            false
        }
        if (empty) plainKey()
    }

    private fun retryAfter(e: ApiStatusException) {
        val until = env.nowMs() + (e.retryAfterMs ?: DEFAULT_RETRY_AFTER_MS)
        state.tryUpdate { it.copy(retryAfterUntil = until) }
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
     * Replaces a current key that can never sign again with a new plain key
     * (attested afterwards by [prepare]). Signs twice first: one failure is not
     * enough, and an error that may pass (a busy Keystore) replaces it only
     * when [stuck] (it kept failing for a day, see [signStuck]).
     */
    private suspend fun repairKey(stuck: Boolean) = KEY_WORK.withLock {
        if (retired) return@withLock
        runCatching {
            if (keys.current() == null) return@runCatching
            val (sig, forGood) = signTwice(PROBE)
            if (sig == null && (forGood || stuck)) {
                keys.deleteCurrent()
                keys.generate(null)
                promoteNew()
            }
        }
    }

    /**
     * Signs with the current key, at most twice: the signature, else whether
     * both failures were for good (no key under the current alias any more, or
     * the Keystore says the key can never sign).
     */
    private fun signTwice(message: ByteArray): Pair<Signed?, Boolean> {
        var forGood = true
        repeat(2) {
            try {
                keys.sign(message)?.let { return it to false }
            } catch (e: Exception) {
                if (!runCatching { keys.isPermanent(e) }.getOrDefault(false)) forGood = false
            }
        }
        return null to forGood
    }

    /**
     * Records that [key] could not seal a report with an error that may pass;
     * true once it failed [SIGN_STUCK_AFTER] reports in a row over at least a
     * day. The record is per key: a new key starts again.
     */
    private fun signStuck(key: P256.Jwk): Boolean {
        val now = env.nowMs()
        var stuck = false
        runCatching {
            state.update { s ->
                val same = s.signFailingKey == key.thumbprint
                val n = if (same) s.signFailures + 1 else 1
                val since = if (same) s.signFailingSince else now
                stuck = n >= SIGN_STUCK_AFTER && now - since >= DAY_MS
                s.copy(signFailingKey = key.thumbprint, signFailures = n, signFailingSince = since)
            }
        }
        return stuck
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

        val s = runCatching { state.load() }.getOrDefault(AttestState())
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
        var stuck = false
        while (key != null) {
            val text = bodyOf(keyPending = false, attestUnavailable = unavailableFor(key))
            val message = Report.sealMessage(aud, iat, nonce, text).toByteArray(Charsets.UTF_8)
            val (sig, forGood) = signTwice(message)
            if (sig != null) {
                signed = sig
                bodyText = text
                // Decided on the state as it is now: another identify may have counted a failure since [s] was read.
                runCatching {
                    state.tryUpdate { if (it.signFailingKey != null) it.copy(signFailingKey = null, signFailures = 0, signFailingSince = 0) else it }
                }
                break
            }
            if (repaired) break
            // An error that may pass (a busy Keystore): this report goes unsealed and the key stays, unless it kept failing for a day.
            stuck = !forGood && signStuck(key)
            if (!forGood && !stuck) break
            // The key exists but can never sign again (for example after a Keystore reset): a new one, within the time left.
            repaired = true
            repairPending = withTimeoutOrNull((timeoutMs / 2 - elapsedMs()).coerceAtLeast(1)) { repairKey(stuck) } == null
            key = runCatching { keys.current() }.getOrNull()
        }
        val sealedBody = bodyText
        val text = sealedBody ?: bodyOf(keyPending = true, attestUnavailable = unavailableFor(null))
        val seal = signed?.let { Report.seal(it.jwk, aud, iat, nonce, it.sigP1363) }
        val envelope = Envelope.seal(Report.json(text, seal), reportKey)

        val answer = net { api.identify(envelope, remaining()) }
        when {
            repaired -> scope.launch(io) {
                if (repairPending) repairKey(stuck)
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

        /** Reports in a row (over at least a day) a key must fail to seal with errors that may pass before it is replaced. */
        const val SIGN_STUCK_AFTER = 3

        /** The one lock of the key work (warm-up, attest, repair) of every engine in the process. */
        private val KEY_WORK = Mutex()
        private val PROBE = "touchque-device-risk:sign-check".toByteArray(Charsets.UTF_8)

        /** The wait after [n] failures in a row: none (the next start), then 1 hour doubling, at most 1 day. */
        fun backoff(n: Int): Long = if (n <= 1) 0 else minOf(HOUR_MS shl minOf(n - 2, 5), DAY_MS)
    }
}
