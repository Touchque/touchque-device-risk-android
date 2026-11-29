package com.touchque.devicerisk.internal

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.rules.Timeout
import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.ProviderException
import java.security.interfaces.ECPublicKey
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * A Keystore stand-in with the two slots of KeystoreSealKey: software keys, a
 * fake chain, and scripted failures of the attested key.
 */
private class FakeKeys(var attestationUnsupported: Boolean = false) : KeyBackend {
    var pair: KeyPair? = null
    var next: KeyPair? = null
    val challenges = mutableListOf<ByteArray?>()
    /** Failures thrown by the next attested generate calls, in order. */
    val failures = ArrayDeque<Exception>()
    /** Whether a failure says it may pass (Android 13+: KeyStoreException.isTransientFailure). */
    var transient: (Exception) -> Boolean = { false }
    /** The current key cannot sign (a key blob the Keystore can no longer use). */
    var broken = false
    var deleted = 0

    override fun current(): P256.Jwk? = pair?.let { P256.jwk(it.public as ECPublicKey) }

    override fun generate(attestationChallenge: ByteArray?): GeneratedKey {
        challenges += attestationChallenge
        if (attestationChallenge != null) {
            failures.removeFirstOrNull()?.let { throw it }
            if (attestationUnsupported) throw ProviderException("Failed to generate attestation certificate chain")
        }
        val fresh = softwareKeyPair()
        next = fresh
        val chain = attestationChallenge?.let { listOf(Bytes.b64("leaf".toByteArray() + it), Bytes.b64("root".toByteArray())) }
        return GeneratedKey(P256.jwk(fresh.public as ECPublicKey), chain)
    }

    override fun promote() {
        pair = checkNotNull(next) { "no new key" }
        next = null
        broken = false
    }

    override fun discard() {
        next = null
    }

    override fun deleteCurrent() {
        pair = null
        deleted++
    }

    override fun sign(message: ByteArray): Signed? =
        pair?.takeUnless { broken }?.let { Signed(P256.jwk(it.public as ECPublicKey), P256.derToP1363(signDer(it.private, message))) }

    override fun isTransient(failure: Exception) = transient(failure)

    override fun isPermanent(failure: Exception) = false

    fun thumbprint() = current()!!.thumbprint
}

/**
 * [keys] for the race tests, where identify runs on a second thread: one call at a time, signatures that fail with
 * an error that may pass while [signFails], a pointer that cannot be written while [promoteFails], and
 * [beforeDiscard] run (outside the lock) before a new key is dropped.
 */
private class RaceKeys(private val keys: FakeKeys) : KeyBackend by keys {
    @Volatile var signFails = false
    @Volatile var promoteFails = false
    @Volatile var beforeDiscard: () -> Unit = {}

    override fun current() = synchronized(keys) { keys.current() }
    override fun generate(attestationChallenge: ByteArray?) = synchronized(keys) { keys.generate(attestationChallenge) }
    override fun promote() {
        if (promoteFails) throw IOException("rename failed: EACCES (Permission denied)")
        synchronized(keys) { keys.promote() }
    }
    override fun deleteCurrent() = synchronized(keys) { keys.deleteCurrent() }
    override fun discard() {
        beforeDiscard()
        synchronized(keys) { keys.discard() }
    }
    override fun sign(message: ByteArray): Signed? {
        if (signFails) throw ProviderException("Keystore operation failed: busy")
        return synchronized(keys) { keys.sign(message) }
    }
}

/**
 * An attest state whose every operation takes [lock], so a test can see a thread waiting for it. Each time the
 * [watched] thread (the key work's, or one identify's) has read the state, before it writes, [afterWatchedRead] runs
 * with the count of such reads: after a plain load (the lock released), or inside an atomic change (the lock held).
 */
private class InterleavingState(private val inner: StateStore = MemoryStateStore()) : StateStore {
    val lock = ReentrantLock()
    @Volatile var watched: Thread? = null
    @Volatile var afterWatchedRead: (Int) -> Unit = {}
    private val reads = AtomicInteger()

    private fun read() {
        if (Thread.currentThread() === watched) afterWatchedRead(reads.incrementAndGet())
    }

    override fun load(): AttestState = lock.withLock { inner.load() }.also { read() }
    override fun save(state: AttestState) = lock.withLock { inner.save(state) }
    override fun update(change: (AttestState) -> AttestState) = lock.withLock { inner.update(change) }
    override fun tryUpdate(readBefore: AttestState?, change: (AttestState) -> AttestState) = lock.withLock {
        inner.tryUpdate(readBefore) { s ->
            read()
            change(s)
        }
    }
}

/** The longest a race test waits for another thread (below the class's timeout: a deadlock fails, never hangs). */
private const val WAIT_LIMIT_MS = 60_000L

/** Touchque's identify endpoint, scripted. */
private class FakeServer : Transport {
    val requests = mutableListOf<JSONObject>()
    val challengeScript = ArrayDeque<() -> HttpResponse>()
    val attestScript = ArrayDeque<() -> HttpResponse>()
    val served = mutableListOf<String>()
    var identifyAnswer: () -> HttpResponse = { ok("""{"requestId":"dre_1","visitorId":"tqv_1","confidence":0.93}""") }

    override fun post(url: String, body: String, timeoutMs: Int): HttpResponse {
        assertEquals("https://api.touchque.com/device-risk/identify", url)
        val j = JSONObject(body)
        requests += j
        return when {
            j.optBoolean("challenge") -> challengeScript.removeFirstOrNull()?.invoke() ?: run {
                val ch = "ch1.${1795683600 + served.size}.${"a".repeat(21)}${served.size % 10}.${"b".repeat(22)}"
                served += ch
                ok("""{"challenge":"$ch"}""")
            }
            j.has("attest") -> attestScript.removeFirstOrNull()?.invoke() ?: ok("""{"attested":true}""")
            j.has("report") -> identifyAnswer()
            else -> error("unexpected request $body")
        }
    }

    fun count(kind: String) = requests.count { if (kind == "challenge") it.optBoolean("challenge") else it.has(kind) }

    companion object {
        fun ok(body: String) = HttpResponse(200, body, null)
        fun status(status: Int, code: String, retryAfterMs: Long? = null) = HttpResponse(status, """{"code":"$code"}""", retryAfterMs)
    }
}

private class FakeEnv(var now: Long = 1_795_683_600_000L, var probe: DeviceProbe = FakeProbe()) : Environment {
    override val packageName = "com.example.shop"
    override val debuggable = false
    override var buildId = "google/husky/husky:15/AP4A.250205.002/12821496:user/release-keys|2025-02-05"
    /**
     * Every blocking device read (the install id file, ANDROID_ID, the traits, the probe) with the thread it ran
     * on, recorded at the call: none may run on the caller's thread. The Thread object, never its name: a
     * coroutine renames its thread while it runs (kotlinx-coroutines debug mode, on under -ea).
     */
    val reads = ConcurrentLinkedQueue<Pair<String, Thread>>()
    private fun <T> read(what: String, value: T): T = value.also { reads += what to Thread.currentThread() }
    override fun sid() = read("sid", "tq2_834c5fd085d2bd830a803f181dfc6baa")
    override fun androidId() = read("androidId", "5F2C1E9A7B3D4C60")
    override fun traits() = read("traits", Traits("phone", "Europe/Istanbul", -180, listOf("tr-TR", "en-US"), "412x915", 2.625))
    override fun probe() = read("probe", probe)
    override fun nowMs() = now
}

/**
 * The Engine's rules over fakes. Every engine's background work (the warm-up, the network calls, and the attest or
 * repair that identify launches after its answer) is a child of [work]: a test that checks such work first waits for
 * it with [settle], so each check reads what that work wrote (a happens-before edge, whatever thread it ran on), and
 * no work outlives its test to hold the process-wide key work lock in the next one. Waits on other threads are on
 * real state, never on a sleep or the clock; [timeout] bounds every wait.
 */
class EngineTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val timeout: Timeout = Timeout.builder().withTimeout(120, TimeUnit.SECONDS).withLookingForStuckThread(true).build()

    private val siteKey = Vectors.obj("testEnvironment").getString("siteKey")
    private val rk = Vectors.json.getJSONObject("reportKey")
    private val server = FakeServer()
    private val keys = FakeKeys()
    private val state = MemoryStateStore()
    private val env = FakeEnv()

    /** The parent of every engine scope in this test. */
    private val work = SupervisorJob()

    private fun engine(k: KeyBackend = keys, st: StateStore = state) = Engine(
        siteKey = siteKey,
        apiBase = "https://api.touchque.com",
        api = Api("https://api.touchque.com", siteKey, server),
        keys = k,
        state = st,
        env = env,
        scope = CoroutineScope(work + Dispatchers.Unconfined),
        io = Dispatchers.Unconfined,
        reportKey = ReportKey(rk.getString("kid"), Bytes.fromB64url(rk.getString("publicX963B64url"))),
        version = "1.0.0",
    )

    /**
     * Waits until no background work of any engine is left, including work that work launched. A launch attaches to
     * [work] before the call that launched it returns, so the work an identify started is waited for.
     */
    private suspend fun settle() {
        while (true) {
            val running = work.children.toList()
            if (running.isEmpty()) return
            running.joinAll()
        }
    }

    @After
    fun noWorkOutlivesItsTest() {
        runBlocking { settle() }
        work.cancel()
    }

    @Test
    fun attestsAtOnceAndKeepsTheAttestedKey() = runBlocking {
        val e = engine()
        e.prepare(needed = false)
        assertEquals(1, server.count("challenge"))
        assertEquals(1, server.count("attest"))
        val attest = server.requests.first { it.has("attest") }
        assertEquals(siteKey, attest.getString("siteKey"))
        val a = attest.getJSONObject("attest")
        assertEquals("android", a.getString("pl"))
        assertEquals(server.served[0], a.getString("ch"))
        assertEquals(2, a.getJSONArray("certChain").length())
        assertArrayEquals(Report.attestChallenge(siteKey, server.served[0]), keys.challenges.single())
        assertNotNull(state.load().attestedFor)
        assertTrue(state.load().attestedFor!!.startsWith(keys.current()!!.thumbprint + "|"))

        // Later starts reuse it: no request, no new key.
        val thumbprint = keys.current()!!.thumbprint
        e.prepare(needed = false)
        engine().prepare(needed = false)
        assertEquals(2, server.requests.size)
        assertEquals(thumbprint, keys.current()!!.thumbprint)
    }

    @Test
    fun aNetworkErrorRetriesOnceWithAFreshChallengeAndAFreshKey() = runBlocking {
        server.attestScript += { throw IOException("connection reset") }
        val e = engine()
        e.prepare(needed = false)
        assertEquals(2, server.count("challenge"))
        assertEquals(2, server.count("attest"))
        assertEquals(2, keys.challenges.size)
        assertFalse(keys.challenges[0]!!.contentEquals(keys.challenges[1]!!))
        val chains = server.requests.filter { it.has("attest") }.map { it.getJSONObject("attest").getJSONArray("certChain").getString(0) }
        assertNotEquals(chains[0], chains[1])
        assertNotNull(state.load().attestedFor)
    }

    @Test
    fun attestUnchallengedRetriesOnceThenWaitsForTheNextStartWithoutBackoff() = runBlocking {
        server.attestScript += { FakeServer.status(400, "attest_unchallenged") }
        server.attestScript += { FakeServer.status(400, "attest_unchallenged") }
        engine().prepare(needed = false)
        assertEquals(2, server.count("attest"))
        assertNull(state.load().attestedFor)
        assertNull(state.load().completedFor)
        assertEquals(0L, state.load().backoffUntil)
        engine().prepare(needed = false)
        assertEquals(3, server.count("attest"))
    }

    @Test
    fun attestedFalseKeepsTheKeyAndNeverMakesANewOneEachDay() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        val e = engine()
        e.prepare(needed = false)
        val s = state.load()
        assertNull(s.attestedFor)
        assertNotNull(s.completedFor)
        assertEquals(env.now + Engine.DAY_MS, s.backoffUntil)
        val thumbprint = keys.thumbprint()

        // The same key, day after day: the server keeps seeing one device.
        for (day in 1..3) {
            env.now += Engine.DAY_MS + 1
            engine().prepare(needed = false)
            assertEquals(1, server.count("attest"))
            assertEquals(thumbprint, keys.thumbprint())
        }
        e.identify("sign_in", 5000)
        assertEquals(thumbprint, lastReport().second!!.getJSONObject("jwk").let { P256.Jwk(it.getString("x"), it.getString("y")).thumbprint })
    }

    @Test
    fun anOsUpdateTestsAnUnattestedDeviceAgainWithoutLosingItsKey() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine().prepare(needed = false)
        val first = keys.thumbprint()

        // An OS update, still rejected: the new key is dropped, the known one stays.
        env.now += Engine.DAY_MS + 1
        env.buildId = "google/husky/husky:15/BP1A.250305.019/13003188:user/release-keys|2025-03-05"
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine().prepare(needed = false)
        assertEquals(2, server.count("attest"))
        assertEquals(first, keys.thumbprint())
        engine().prepare(needed = false)
        assertEquals(2, server.count("attest"))

        // The next update, attested: the new key replaces the old one.
        env.now += Engine.DAY_MS + 1
        env.buildId = "google/husky/husky:16/BP2A.250605.031/13578342:user/release-keys|2025-06-05"
        engine().prepare(needed = false)
        assertEquals(3, server.count("attest"))
        assertNotEquals(first, keys.thumbprint())
        assertTrue(state.load().attestedFor!!.startsWith(keys.thumbprint() + "|"))
    }

    @Test
    fun neededAfterAttestedFalseKeepsTheKeyWhenTheNewOneIsRejectedToo() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        val e = engine()
        e.prepare(needed = false)
        val first = keys.thumbprint()
        // Within the day's back-off, "needed" waits.
        e.prepare(needed = true)
        assertEquals(1, server.count("attest"))
        env.now += Engine.DAY_MS + 1
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        e.prepare(needed = true)
        assertEquals(2, server.count("attest"))
        assertEquals(first, keys.thumbprint())
        assertNull(keys.next)
    }

    @Test
    fun aFailedAttestAfterAGoodChallengeBacksOffInsteadOfMakingAKeyEachStart() = runBlocking {
        repeat(4) { server.attestScript += { FakeServer.status(503, "unavailable") } }
        engine().prepare(needed = false)
        // One retry at once, then the next start.
        assertEquals(2, server.count("attest"))
        val sealing = keys.thumbprint()
        engine().prepare(needed = false)
        assertEquals(4, server.count("attest"))
        // Then an hour: starts within it make no key and no call.
        engine().prepare(needed = false)
        engine().prepare(needed = false)
        assertEquals(4, server.count("attest"))
        assertEquals(4, keys.challenges.size)
        // The key that seals reports never changed (the new ones were dropped).
        assertEquals(sealing, keys.thumbprint())
        env.now += Engine.HOUR_MS
        engine().prepare(needed = false)
        assertEquals(5, server.count("attest"))
        assertTrue(state.load().attestedFor!!.startsWith(keys.thumbprint() + "|"))
    }

    @Test
    fun rateLimitHonoursRetryAfterAndIsNotAFailure() = runBlocking {
        server.attestScript += { FakeServer.status(429, "rate_limited", retryAfterMs = 120_000) }
        engine().prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(env.now + 120_000, state.load().retryAfterUntil)
        assertEquals(0L, state.load().backoffUntil)
        assertNull(state.load().completedFor)

        env.now += 60_000
        engine().prepare(needed = false)
        assertEquals(1, server.count("attest"))
        env.now += 61_000
        engine().prepare(needed = false)
        assertEquals(2, server.count("attest"))
    }

    @Test
    fun aRateLimitedChallengeLeavesASealedKey() = runBlocking {
        server.challengeScript += { FakeServer.status(429, "rate_limited", retryAfterMs = 30_000) }
        engine().prepare(needed = false)
        assertEquals(0, server.count("attest"))
        assertNotNull(keys.current())
        assertEquals(listOf<ByteArray?>(null), keys.challenges)
        assertEquals(env.now + 30_000, state.load().retryAfterUntil)
    }

    @Test
    fun aTransientKeystoreFailureIsRetriedAndNeverMarksTheDeviceUnsupported() = runBlocking {
        keys.transient = { true }
        keys.failures += ProviderException("Failed to generate key pair.")
        val e = engine()
        e.start().join()
        assertEquals(2, keys.challenges.size)
        assertNotNull(keys.challenges[0])
        assertNull(keys.challenges[1])
        assertNotNull(keys.current())
        assertFalse(state.load().attestUnsupported)
        assertTrue(state.load().attestUnavailable)
        assertEquals(0, server.count("attest"))

        // Reports are sealed by the plain key and say attest_unavailable.
        e.identify("sign_in", 5000)
        val (body, seal) = lastReport()
        assertNotNull(seal)
        assertEquals(listOf("attest_unavailable"), flags(body))

        // The next start tries again and attests; the flag goes.
        e.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertNotNull(state.load().attestedFor)
        assertFalse(state.load().attestUnavailable)
        e.identify("sign_in", 5000)
        assertEquals(emptyList<String>(), flags(lastReport().first))
    }

    @Test
    fun transientKeystoreFailuresBackOffFromOneHourToOneDay() = runBlocking {
        keys.transient = { true }
        repeat(40) { keys.failures += ProviderException("Failed to generate key pair.") }
        val tries = mutableListOf<Int>()
        // 30 days of hourly starts.
        for (hour in 0 until 30 * 24) {
            val before = keys.challenges.count { it != null }
            engine().prepare(needed = false)
            if (keys.challenges.count { it != null } > before) tries += hour
            env.now += Engine.HOUR_MS
        }
        assertFalse(state.load().attestUnsupported)
        // The next start, then 1, 2, 4, 8, 16 hours, then once a day.
        assertEquals(listOf(0, 1, 2, 4, 8, 16, 32), tries.take(7))
        assertEquals(24, tries[7] - tries[6])
        assertTrue(tries.size in 30..40)
        // A key seals all along.
        assertNotNull(keys.current())
    }

    @Test
    fun onlyThreePermanentKeystoreFailuresMarkTheDeviceAndAnOsUpdateOrAWeekTestsAgain() = runBlocking {
        val k = FakeKeys(attestationUnsupported = true)
        engine(k).prepare(needed = false)
        assertFalse(state.load().attestUnsupported)
        engine(k).prepare(needed = false)
        assertFalse(state.load().attestUnsupported)
        env.now += Engine.HOUR_MS
        engine(k).prepare(needed = false)
        assertTrue(state.load().attestUnsupported)
        val attempts = k.challenges.count { it != null }
        assertEquals(3, attempts)
        assertEquals(1, k.challenges.count { it == null })

        // Not tried again on later starts or on "needed" during the week...
        env.now += Engine.DAY_MS
        engine(k).prepare(needed = false)
        engine(k).prepare(needed = true)
        assertEquals(attempts, k.challenges.count { it != null })

        // ...but after an OS update,
        env.buildId = "google/husky/husky:16/BP2A.250605.031/13578342:user/release-keys|2025-06-05"
        engine(k).prepare(needed = false)
        assertEquals(attempts + 1, k.challenges.count { it != null })
        assertTrue(state.load().attestUnsupported)

        // and a week later; once the Keystore can attest, the device is attested.
        env.now += Engine.WEEK_MS
        k.attestationUnsupported = false
        engine(k).prepare(needed = false)
        assertFalse(state.load().attestUnsupported)
        assertTrue(state.load().attestedFor!!.startsWith(k.thumbprint() + "|"))
        assertEquals(1, server.count("attest"))
    }

    @Test
    fun neededMakesANewKeyOnlyAfterACompletedAttest() = runBlocking {
        // Both attempts lost on the network: no completed attest, so "needed" is ignored.
        server.attestScript += { throw IOException("timeout") }
        server.attestScript += { throw IOException("timeout") }
        val e = engine()
        e.prepare(needed = false)
        assertEquals(2, keys.challenges.size)
        e.prepare(needed = true)
        assertEquals(2, keys.challenges.size)
        assertEquals(2, server.count("attest"))

        // After a completed attest (HTTP 200), "needed" makes a new key and attests it.
        e.prepare(needed = false)
        assertEquals(3, server.count("attest"))
        val before = keys.current()!!.thumbprint
        e.prepare(needed = true)
        assertEquals(4, server.count("attest"))
        assertNotEquals(before, keys.current()!!.thumbprint)
        assertTrue(state.load().attestedFor!!.startsWith(keys.current()!!.thumbprint))
    }

    @Test
    fun identifySendsASealedEncryptedAppReport() = runBlocking {
        val e = engine()
        e.start().join()
        val out = e.identify("sign_up", 5000)
        assertEquals(EngineIdentification("dre_1", "tqv_1", 0.93), out)

        val reportRequest = server.requests.last()
        assertEquals(setOf("siteKey", "report"), reportRequest.keys().asSequence().toSet())
        val (body, seal) = lastReport()
        assertEquals(1, body.getInt("v"))
        assertEquals("android", body.getString("pl"))
        assertEquals("sign_up", body.getString("p"))
        assertEquals("android-app:com.example.shop", body.getString("aud"))
        assertEquals(env.now / 1000, body.getLong("iat"))
        assertTrue(Regex("^[A-Za-z0-9_-]{22}$").matches(body.getString("nonce")))
        assertEquals("tq2_834c5fd085d2bd830a803f181dfc6baa", body.getString("sid"))
        assertEquals("and:5f2c1e9a7b3d4c60", body.getString("aid"))
        assertEquals(server.served.last(), body.getString("ch"))
        assertEquals("1.0.0", body.getString("tv"))
        val t = body.getJSONObject("t")
        assertEquals("Android", t.getString("os"))
        assertEquals("App", t.getString("br"))
        assertEquals(0, t.getInt("bv"))
        assertEquals("phone", t.getString("pf"))
        assertEquals(-180, t.getInt("tzo"))
        assertEquals("412x915", t.getString("scr"))
        assertEquals(2.625, t.getDouble("dpr"), 0.0)
        assertEquals(5, t.getInt("tp"))
        assertEquals(0, body.getJSONObject("s").getJSONArray("app").length())
        assertTrue(body.has("ms"))
        // No hardware details.
        for (k in listOf("hw", "c", "m", "gpu", "model")) assertFalse(k, t.has(k) || body.has(k))

        assertNotNull(seal)
        val jwk = seal!!.getJSONObject("jwk")
        assertEquals(keys.current()!!.x, jwk.getString("x"))
        assertEquals("android-app:com.example.shop", seal.getString("aud"))
        assertEquals(body.getLong("iat"), seal.getLong("iat"))
        assertEquals(body.getString("nonce"), seal.getString("nonce"))
    }

    @Test
    fun withoutAKeyTheReportGoesUnsealedWithKeyPending() = runBlocking {
        // No warm-up: the key never becomes ready; identify waits half its timeout.
        val e = engine()
        val started = System.nanoTime()
        e.identify("sign_in", 400)
        assertTrue((System.nanoTime() - started) / 1_000_000 >= 190)
        val (body, seal) = lastReport()
        assertNull(seal)
        assertEquals(listOf("key_pending"), (0 until body.getJSONObject("s").getJSONArray("app").length()).map { body.getJSONObject("s").getJSONArray("app").getString(it) })
    }

    @Test
    fun aKeyThatCannotSignIsReplacedNotLeftUnsealed() = runBlocking {
        val e = engine()
        e.start().join()
        val old = keys.thumbprint()
        keys.broken = true
        e.identify("sign_in", 5000)
        // The replacement is attested in the background: wait for that work before reading what it wrote.
        settle()
        val (body, seal) = lastReport()
        assertNotNull("sealed by the replacement key", seal)
        assertEquals(emptyList<String>(), flags(body))
        assertEquals(1, keys.deleted)
        assertNotEquals(old, keys.thumbprint())
        assertEquals(2, server.count("attest"))
        assertTrue(state.load().attestedFor!!.startsWith(keys.thumbprint() + "|"))
        // A key that signs is never replaced.
        e.identify("sign_in", 5000)
        assertEquals(1, keys.deleted)
    }

    @Test
    fun withoutAChallengeThereIsNoReport() = runBlocking {
        val e = engine()
        e.start().join()
        server.challengeScript += { throw IOException("connection reset") }
        try {
            e.identify("sign_in", 5000)
            fail("expected the challenge's failure")
        } catch (x: IOException) {
        }
        server.challengeScript += { FakeServer.status(503, "unavailable") }
        try {
            e.identify("sign_in", 5000)
            fail("expected the challenge's failure")
        } catch (x: ApiStatusException) {
            assertEquals(503, x.status)
        }
        assertEquals(0, server.count("report"))
        // The engine still works afterwards.
        e.identify("sign_in", 5000)
        assertEquals(server.served.last(), lastReport().first.getString("ch"))
    }

    @Test
    fun attestNeededInTheAnswerReattestsInTheBackground() = runBlocking {
        val e = engine()
        e.start().join()
        val before = keys.current()!!.thumbprint
        server.identifyAnswer = { FakeServer.ok("""{"requestId":"dre_2","visitorId":"tqv_2","confidence":0.5,"attest":"needed"}""") }
        e.identify("sign_in", 5000)
        settle()
        assertEquals(2, server.count("attest"))
        assertNotEquals(before, keys.current()!!.thumbprint)
    }

    @Test
    fun serverRefusalsCarryStatusAndCode() = runBlocking {
        val e = engine()
        e.start().join()
        server.identifyAnswer = { FakeServer.status(403, "app_not_listed") }
        try {
            e.identify("sign_in", 5000)
            fail("expected a refusal")
        } catch (x: ApiStatusException) {
            assertEquals(403, x.status)
            assertEquals("app_not_listed", x.code)
        }
        server.identifyAnswer = { HttpResponse(429, """{"code":"rate_limited"}""", 60_000) }
        try {
            e.identify("sign_in", 5000)
            fail("expected a rate limit")
        } catch (x: ApiStatusException) {
            assertEquals(429, x.status)
            assertEquals(60_000L, x.retryAfterMs)
        }
    }

    @Test
    fun aRedirectIsRefusedNotFollowed() = runBlocking {
        val e = engine()
        e.start().join()
        server.identifyAnswer = { HttpResponse(302, "", null) }
        try {
            e.identify("sign_in", 5000)
            fail("expected a refusal")
        } catch (x: ApiStatusException) {
            assertEquals(302, x.status)
            assertEquals("redirect", x.code)
        }
    }

    @Test
    fun identifyRunsOnTheSdkDispatcherNotTheCallersThread() = runBlocking {
        // The threads the injected io dispatcher runs on, compared by identity (a coroutine renames its thread
        // while it runs, so a name read after the fact may carry " @coroutine#N").
        val ioThreads = ConcurrentLinkedQueue<Thread>()
        val pool = Executors.newSingleThreadExecutor { r -> Thread(r, "touchque-test-io").also { ioThreads += it } }
        // Every blocking call, recorded on its own thread when it is made: the device reads (FakeEnv), the
        // Keystore, the state file and the network.
        val calls = env.reads
        fun <T> on(what: String, block: () -> T): T {
            calls += what to Thread.currentThread()
            return block()
        }
        val recordingKeys = object : KeyBackend by keys {
            override fun current() = on("keys.current") { keys.current() }
            override fun generate(attestationChallenge: ByteArray?) = on("keys.generate") { keys.generate(attestationChallenge) }
            override fun promote() = on("keys.promote") { keys.promote() }
            override fun sign(message: ByteArray) = on("keys.sign") { keys.sign(message) }
        }
        val recordingState = object : StateStore by state {
            override fun load() = on("state.load") { state.load() }
            override fun save(state: AttestState) = on("state.save") { this@EngineTest.state.save(state) }
            override fun update(change: (AttestState) -> AttestState) = on("state.update") { state.update(change) }
            override fun tryUpdate(readBefore: AttestState?, change: (AttestState) -> AttestState) =
                on("state.tryUpdate") { state.tryUpdate(readBefore, change) }
        }
        try {
            val io = pool.asCoroutineDispatcher()
            val e = Engine(
                siteKey = siteKey,
                apiBase = "https://api.touchque.com",
                api = Api("https://api.touchque.com", siteKey) { url, body, timeoutMs -> on("post") { server.post(url, body, timeoutMs) } },
                keys = recordingKeys,
                state = recordingState,
                env = env,
                scope = CoroutineScope(work + io),
                io = io,
                reportKey = ReportKey(rk.getString("kid"), Bytes.fromB64url(rk.getString("publicX963B64url"))),
                version = "1.0.0",
            )
            val caller = Thread.currentThread()
            e.start().join()
            settle()
            calls.clear()
            e.identify("sign_in", 5000)
            settle()
            assertTrue("a sealed report", lastReport().second != null)
            val made = calls.map { it.first }.toSet()
            for (call in listOf("probe", "traits", "androidId", "sid", "keys.current", "keys.sign", "state.load", "post")) {
                assertTrue("identify made $call: $made", call in made)
            }
            assertTrue("one io thread: $ioThreads", ioThreads.size == 1)
            assertEquals("calls off the io thread", emptyList<String>(), calls.filter { it.second !in ioThreads }.map { it.first })
            assertTrue("no call on the caller's thread", calls.none { it.second === caller })
        } finally {
            settle()
            pool.shutdownNow()
        }
    }

    @Test
    fun theTimeoutHoldsWhileASocketIgnoresInterrupts() = runBlocking {
        // A blocking read that, like a real socket read, ignores Thread.interrupt: it hangs until the test lets it go
        // (or a cap far beyond the timeout), and counts the reads that ended.
        val letGo = CountDownLatch(1)
        val ended = AtomicInteger()
        fun stuck(): HttpResponse {
            val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (letGo.count > 0 && System.nanoTime() < until) {
                try {
                    letGo.await(until - System.nanoTime(), TimeUnit.NANOSECONDS)
                } catch (_: InterruptedException) {
                }
            }
            ended.incrementAndGet()
            return FakeServer.ok("{}")
        }
        val e = Engine(
            siteKey = siteKey,
            apiBase = "https://api.touchque.com",
            api = Api("https://api.touchque.com", siteKey, server),
            keys = keys,
            state = state,
            env = env,
            scope = CoroutineScope(work + Dispatchers.IO),
            io = Dispatchers.IO,
            reportKey = ReportKey(rk.getString("kid"), Bytes.fromB64url(rk.getString("publicX963B64url"))),
            version = "1.0.0",
        )
        keys.generate(null)
        keys.promote()
        // The warm-up first: the key is ready, so identify never waits for it.
        e.start().join()
        settle()
        try {
            // The challenge hangs, then the report hangs: each identify still ends at its timeout, while the read hangs.
            server.challengeScript.addLast { stuck() }
            for (case in listOf("challenge", "report")) {
                if (case == "report") server.identifyAnswer = { stuck() }
                val started = System.nanoTime()
                val out = runCatching { withTimeout(400) { e.identify("sign_in", 400) } }
                val elapsed = (System.nanoTime() - started) / 1_000_000
                assertTrue("$case: ${out.exceptionOrNull()}", out.exceptionOrNull() is TimeoutCancellationException)
                assertEquals("$case: identify returned while the read still hung", 0, ended.get())
                assertTrue("$case took $elapsed ms", elapsed < 15_000)
            }
        } finally {
            letGo.countDown()
            settle()
        }
    }

    // The real KeystoreSealKey (two aliases and a pointer file) over an in-memory Keystore. Each start of the app is
    // a new KeystoreSealKey and a new Engine over the same Keystore, folder and state.

    private val keystore = MemoryKeystore()
    private val sealFiles = FaultyPointerFiles()
    private val sealFolder by lazy { File(tmp.root, "touchque-device-risk") }

    private fun sealKeys() = KeystoreSealKey(lazy { sealFolder }, keystore, sealFiles) { state.load().knownKeys() }

    /** The alias the pointer file names, or null when there is no pointer. */
    private fun sealPointer(): String? = File(sealFolder, KeystoreSealKey.POINTER).takeIf { it.isFile }?.readText()

    /** The key the pointer names. */
    private fun pointedKey(): String? = sealPointer()?.let(keystore::thumbprintOf)

    /** The thumbprints of the keys every attest sent, in order. */
    private fun attestedKeys() = server.requests.filter { it.has("attest") }
        .map { MemoryKeystore.thumbprintOfLeaf(it.getJSONObject("attest").getJSONArray("certChain").getString(0)) }

    private fun sealedBy(seal: JSONObject?) = seal!!.getJSONObject("jwk").let { P256.Jwk(it.getString("x"), it.getString("y")).thumbprint }

    private fun tagOf(thumbprint: String) = "$thumbprint|https://api.touchque.com|$siteKey"

    private val osUpdate = "google/husky/husky:16/BP2A.250605.031/13578342:user/release-keys|2025-06-05"

    @Test
    fun keystoreAFreshInstallAttestsItsFirstKeyAndThatKeySeals() = runBlocking {
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        val attested = attestedKeys().single()
        assertNotNull("the pointer is written", sealPointer())
        assertEquals(attested, pointedKey())
        assertEquals(tagOf(attested), state.load().attestedFor)
        assertEquals(tagOf(attested), state.load().completedFor)
        assertEquals(1, keystore.keys.size)
        e.identify("sign_in", 5000)
        val (body, seal) = lastReport()
        assertEquals("the attested key seals", attested, sealedBy(seal))
        assertEquals(emptyList<String>(), flags(body))
    }

    @Test
    fun keystoreASecondStartAfterAttestedTrueMakesNoKeyAndNoCall() = runBlocking {
        engine(sealKeys()).prepare(needed = false)
        val attested = attestedKeys().single()
        val requests = server.requests.size
        val e = engine(sealKeys())
        e.prepare(needed = false)
        engine(sealKeys()).prepare(needed = false)
        assertEquals(requests, server.requests.size)
        assertEquals(1, keystore.generated.size)
        assertEquals(attested, pointedKey())
        assertEquals(tagOf(attested), state.load().attestedFor)
        e.identify("sign_in", 5000)
        assertEquals(attested, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAttestedFalseKeepsTheAttestedKeyWithItsBackoff() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine(sealKeys()).prepare(needed = false)
        val first = attestedKeys().single()
        assertEquals(first, pointedKey())
        assertNull(state.load().attestedFor)
        assertEquals(tagOf(first), state.load().completedFor)
        assertEquals(env.now + Engine.DAY_MS, state.load().backoffUntil)

        // The second start, and the days after it: no new key, no second attest, the same key.
        engine(sealKeys()).prepare(needed = false)
        env.now += Engine.DAY_MS + 1
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(1, keystore.generated.size)
        assertEquals(emptyList<String>(), keystore.deleted)
        assertEquals(first, pointedKey())
        assertEquals(tagOf(first), state.load().completedFor)
        e.identify("sign_in", 5000)
        assertEquals(first, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreALaterAttestedKeyReplacesTheOldOneOnlyWhenTouchqueAccepts() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine(sealKeys()).prepare(needed = false)
        val first = pointedKey()!!
        val firstAlias = sealPointer()!!

        // An OS update: a new key is made beside the old one, and attested.
        env.now += Engine.DAY_MS + 1
        env.buildId = osUpdate
        var sealedDuringAttest: String? = null
        var keysDuringAttest = 0
        server.attestScript += {
            sealedDuringAttest = sealKeys().sign("probe".toByteArray())?.jwk?.thumbprint
            keysDuringAttest = keystore.keys.size
            FakeServer.ok("""{"attested":true}""")
        }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(2, keysDuringAttest)
        assertEquals("the pending key never seals before it is promoted", first, sealedDuringAttest)
        val second = attestedKeys()[1]
        assertNotEquals(first, second)
        assertEquals(second, pointedKey())
        assertNotEquals(firstAlias, sealPointer())
        assertEquals(listOf(firstAlias), keystore.deleted)
        assertEquals(1, keystore.keys.size)
        assertEquals(tagOf(second), state.load().attestedFor)
        e.identify("sign_in", 5000)
        assertEquals(second, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreARejectedReplacementDeletesOnlyThePendingKey() = runBlocking {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine(sealKeys()).prepare(needed = false)
        val first = pointedKey()!!
        val firstAlias = sealPointer()!!

        env.now += Engine.DAY_MS + 1
        env.buildId = osUpdate
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(2, server.count("attest"))
        val pendingAlias = keystore.generated.last()
        assertNotEquals(firstAlias, pendingAlias)
        assertEquals(listOf(pendingAlias), keystore.deleted)
        assertEquals(setOf(firstAlias), keystore.keys.keys)
        assertEquals(firstAlias, sealPointer())
        assertEquals(tagOf(first), state.load().completedFor)
        e.identify("sign_in", 5000)
        assertEquals(first, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAPlainKeyIsPromotedAndSealsThenAnAttestedOneReplacesIt() = runBlocking {
        server.challengeScript += { FakeServer.status(429, "rate_limited", retryAfterMs = 30_000) }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(0, server.count("attest"))
        assertNotNull("the pointer is written", sealPointer())
        val plain = pointedKey()!!
        e.identify("sign_in", 5000)
        assertEquals(plain, sealedBy(lastReport().second))

        // After Retry-After: the plain key never completed an attest, so the attested key replaces it.
        env.now += 30_001
        engine(sealKeys()).prepare(needed = false)
        val attested = attestedKeys().single()
        assertNotEquals(plain, attested)
        assertEquals(attested, pointedKey())
        assertEquals(1, keystore.keys.size)
        e.identify("sign_in", 5000)
        assertEquals(attested, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAKeyThatCannotSignIsRepairedAndTheReplacementSeals() = runBlocking {
        val e = engine(sealKeys())
        e.prepare(needed = false)
        val oldAlias = sealPointer()!!
        val old = pointedKey()!!
        keystore.broken += oldAlias
        e.identify("sign_in", 5000)
        // The replacement is attested in the background and becomes the current key: wait for that work.
        settle()
        val (body, seal) = lastReport()
        assertNotNull("sealed by the replacement key", seal)
        assertEquals(emptyList<String>(), flags(body))
        assertNotEquals(old, sealedBy(seal))
        assertTrue(oldAlias in keystore.deleted)
        assertEquals(2, server.count("attest"))
        assertEquals(attestedKeys().last(), pointedKey())
        assertEquals(tagOf(pointedKey()!!), state.load().attestedFor)
        assertEquals(1, keystore.keys.size)
        e.identify("sign_in", 5000)
        assertEquals(pointedKey(), sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAStalePendingKeyFromACrashedFirstStartIsNeverUsed() = runBlocking {
        // The first start died between generate and promote: no pointer, a key in the second slot.
        val stale = keystore.put(KeystoreSealKey.ALIAS_NEXT)
        val e = engine(sealKeys())
        e.prepare(needed = false)
        val attested = attestedKeys().single()
        assertNotEquals(stale, attested)
        assertEquals(attested, pointedKey())
        assertEquals(1, keystore.keys.size)
        e.identify("sign_in", 5000)
        assertEquals(attested, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAPointerToAMissingKeyNeverUsesThePendingKeyInTheOtherSlot() = runBlocking {
        sealFolder.mkdirs()
        File(sealFolder, KeystoreSealKey.POINTER).writeText(KeystoreSealKey.ALIAS_NEXT)
        val pending = keystore.put(KeystoreSealKey.ALIAS)
        val e = engine(sealKeys())
        e.prepare(needed = false)
        val attested = attestedKeys().single()
        assertNotEquals(pending, attested)
        assertEquals(attested, pointedKey())
        assertEquals(1, keystore.keys.size)
        e.identify("sign_in", 5000)
        assertEquals(attested, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreALegacyAttestedKeyWithoutAPointerKeepsSealing() = runBlocking {
        val legacy = keystore.put(KeystoreSealKey.ALIAS)
        state.save(AttestState(attestedFor = tagOf(legacy), completedFor = tagOf(legacy), completedBuild = env.buildId))
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(0, server.count("challenge"))
        assertEquals(setOf(KeystoreSealKey.ALIAS), keystore.keys.keys)
        e.identify("sign_in", 5000)
        assertEquals(legacy, sealedBy(lastReport().second))
    }

    // The failure paths over the real KeystoreSealKey.

    /** A first install whose first key Touchque attested: that key, in the second slot. */
    private suspend fun attestedFirstKey(): String {
        engine(sealKeys()).prepare(needed = false)
        val k1 = attestedKeys().single()
        assertEquals(KeystoreSealKey.ALIAS_NEXT, sealPointer())
        assertEquals(tagOf(k1), state.load().attestedFor)
        return k1
    }

    /** A first key that completed attested:false, then an OS update and a day: the next start makes a new key beside it. */
    private suspend fun rejectedFirstKeyBeforeAnOsUpdate(): String {
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine(sealKeys()).prepare(needed = false)
        val k1 = pointedKey()!!
        env.now += Engine.DAY_MS + 1
        env.buildId = osUpdate
        return k1
    }

    @Test
    fun keystoreAPointerThatCannotBeReadNeverDeletesTheAttestedKey() = runBlocking {
        val k1 = attestedFirstKey()
        val requests = server.requests.size
        sealFiles.faults.fail("read")
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals("no challenge, no new key", requests, server.requests.size)
        assertEquals(1, keystore.generated.size)
        assertEquals(emptyList<String>(), keystore.deleted)
        e.identify("sign_in", 5000)
        assertEquals("the attested key still seals", k1, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAnEmptyPointerAfterAPowerLossKeepsTheAttestedKey() = runBlocking {
        val k1 = attestedFirstKey()
        File(sealFolder, KeystoreSealKey.POINTER).writeText("")
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(emptyList<String>(), keystore.deleted)
        assertEquals(KeystoreSealKey.ALIAS_NEXT, sealPointer())
        e.identify("sign_in", 5000)
        assertEquals(k1, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAKeystoreReadErrorNeverMakesOrReplacesAKey() = runBlocking {
        val k1 = attestedFirstKey()
        keystore.faults.fail("publicJwk")
        val e = engine(sealKeys())
        // The warm-up cannot read the key, and still ends: identify does not wait for a key.
        e.start().join()
        e.identify("sign_in", 5000)
        val (body, seal) = lastReport()
        assertNull("the key cannot be read: unsealed this time", seal)
        assertEquals(listOf("key_pending"), flags(body))
        assertEquals(1, keystore.generated.size)
        assertEquals(emptyList<String>(), keystore.deleted)
        assertEquals(1, server.count("attest"))
        assertEquals(tagOf(k1), state.load().attestedFor)
        // Once the Keystore answers again, the same key seals.
        keystore.faults.heal("publicJwk")
        e.identify("sign_in", 5000)
        assertEquals(k1, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreABusyKeystoreWhileSigningNeverReplacesTheKey() = runBlocking {
        val k1 = attestedFirstKey()
        keystore.faults.fail("sign")
        val e = engine(sealKeys())
        e.prepare(needed = false)
        e.identify("sign_in", 5000)
        val (body, seal) = lastReport()
        assertNull(seal)
        assertEquals(listOf("key_pending"), flags(body))
        assertEquals("no repair on an error that may pass", emptyList<String>(), keystore.deleted)
        assertEquals(1, keystore.generated.size)
        keystore.faults.heal("sign")
        e.identify("sign_in", 5000)
        assertEquals(k1, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAnUnrecoverableKeyIsReplacedAfterTwoFailures() = runBlocking {
        val k1 = attestedFirstKey()
        val alias = sealPointer()!!
        keystore.brokenError = { java.security.UnrecoverableKeyException("Failed to obtain information about key") }
        keystore.broken += alias
        val e = engine(sealKeys())
        e.start().join()
        e.identify("sign_in", 5000)
        // The replacement is attested in the background (a new key beside it): wait for that work.
        settle()
        val seal = lastReport().second
        assertNotNull(seal)
        assertNotEquals(k1, sealedBy(seal))
        assertTrue(alias in keystore.deleted)
        assertEquals(2, server.count("attest"))
        assertEquals(attestedKeys().last(), pointedKey())
        assertEquals(tagOf(pointedKey()!!), state.load().attestedFor)
    }

    @Test
    fun keystoreOneFailedSignIsNotEnoughToReplaceTheKey() = runBlocking {
        val k1 = attestedFirstKey()
        keystore.brokenError = { java.security.UnrecoverableKeyException("Failed to obtain information about key") }
        keystore.faults.fail("sign", times = 1)
        keystore.transientError = { java.security.UnrecoverableKeyException("Failed to obtain information about key") }
        val e = engine(sealKeys())
        e.start().join()
        e.identify("sign_in", 5000)
        settle()
        assertEquals(k1, sealedBy(lastReport().second))
        assertEquals(emptyList<String>(), keystore.deleted)
    }

    @Test
    fun keystoreHadKeyComesFromTheReadThatDecidedTheAttest() = runBlocking {
        val k1 = rejectedFirstKeyBeforeAnOsUpdate()
        // The first read of the current key works; any later one fails.
        keystore.faults.fail("publicJwk:${KeystoreSealKey.ALIAS_NEXT}", times = 1, after = 1)
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"boot_unverified"}""") }
        engine(sealKeys()).prepare(needed = false)
        assertEquals(2, server.count("attest"))
        assertEquals("the known key is never thrown away for a rejected one", k1, pointedKey())
        assertEquals(1, keystore.keys.size)
        assertEquals(tagOf(k1), state.load().completedFor)
    }

    @Test
    fun keystoreAPointerThatCannotBeWrittenBacksOffAndSendsUnsealedReports() = runBlocking {
        sealFiles.faults.fail("replace")
        val e = engine(sealKeys())
        // The warm-up: its key cannot become the current one, and it still ends, so identify does not wait for a key.
        e.start().join()
        assertEquals(1, server.count("challenge"))
        assertEquals("the first key is not attested when it cannot become the current key", 0, server.count("attest"))
        assertEquals(1, state.load().failures)
        assertNull(sealPointer())
        assertEquals(emptyList<String>(), keystore.keys.keys.toList())
        e.identify("sign_in", 5000)
        assertNull(lastReport().second)
        assertEquals(listOf("key_pending"), flags(lastReport().first))
        // The next start tries again; after that, an hour.
        engine(sealKeys()).prepare(needed = false)
        assertEquals(2, keystore.generated.size)
        val challenges = server.count("challenge")
        val generated = keystore.generated.size
        for (start in 1..3) engine(sealKeys()).prepare(needed = false)
        assertEquals("no challenge in the back-off", challenges, server.count("challenge"))
        assertEquals("no key in the back-off", generated, keystore.generated.size)
        // Once the folder can be written, the first key is attested and seals.
        sealFiles.faults.heal("replace")
        env.now += Engine.HOUR_MS
        val f = engine(sealKeys())
        f.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(attestedKeys().single(), pointedKey())
        assertEquals(tagOf(pointedKey()!!), state.load().attestedFor)
        f.identify("sign_in", 5000)
        assertEquals(pointedKey(), sealedBy(lastReport().second))
    }

    @Test
    fun keystoreNetworkErrorsOnAFirstKeyKeepItSealingAndBackOff() = runBlocking {
        server.attestScript += { throw IOException("connection reset") }
        server.attestScript += { throw IOException("connection reset") }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(2, server.count("attest"))
        val first = attestedKeys()[0]
        assertEquals("the first key stays the current one", first, pointedKey())
        assertEquals("the retry's key was dropped", 1, keystore.keys.size)
        assertEquals(1, state.load().failures)
        assertNull(state.load().completedFor)
        e.identify("sign_in", 5000)
        assertEquals(first, sealedBy(lastReport().second))
        // The next start attests again and the new key replaces the never-completed one.
        engine(sealKeys()).prepare(needed = false)
        assertEquals(3, server.count("attest"))
        assertEquals(attestedKeys().last(), pointedKey())
        assertEquals(1, keystore.keys.size)
    }

    @Test
    fun keystoreServerErrorsOnAPendingKeyDiscardItAndKeepTheKnownKey() = runBlocking {
        val k1 = rejectedFirstKeyBeforeAnOsUpdate()
        server.attestScript += { FakeServer.status(503, "unavailable") }
        server.attestScript += { FakeServer.status(502, "bad_gateway") }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(3, server.count("attest"))
        assertEquals(k1, pointedKey())
        assertEquals(1, keystore.keys.size)
        assertEquals(2, keystore.deleted.size)
        assertEquals(1, state.load().failures)
        e.identify("sign_in", 5000)
        assertEquals(k1, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAttestUnchallengedOnAPendingKeyRetriesWithAFreshKey() = runBlocking {
        rejectedFirstKeyBeforeAnOsUpdate()
        server.attestScript += { FakeServer.status(400, "attest_unchallenged") }
        engine(sealKeys()).prepare(needed = false)
        assertEquals(3, server.count("attest"))
        val (_, rejected, accepted) = attestedKeys()
        assertNotEquals(rejected, accepted)
        assertEquals(accepted, pointedKey())
        assertEquals(1, keystore.keys.size)
        assertEquals(tagOf(accepted), state.load().attestedFor)
    }

    @Test
    fun keystoreAnotherRefusalKeepsTheFirstKeyAndWaitsADay() = runBlocking {
        server.attestScript += { FakeServer.status(400, "attest_invalid") }
        val e = engine(sealKeys())
        e.prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(env.now + Engine.DAY_MS, state.load().backoffUntil)
        val first = attestedKeys().single()
        assertEquals(first, pointedKey())
        engine(sealKeys()).prepare(needed = false)
        assertEquals(1, server.count("attest"))
        e.identify("sign_in", 5000)
        assertEquals(first, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAKeystoreThatCannotAttestGivesAPlainKeyAndIsMarkedAfterThreeFailures() = runBlocking {
        keystore.faults.fail("generateAttested")
        val e = engine(sealKeys())
        e.prepare(needed = false)
        val plain = pointedKey()!!
        assertTrue(state.load().attestUnavailable)
        e.identify("sign_in", 5000)
        assertEquals(plain, sealedBy(lastReport().second))
        assertEquals(listOf("attest_unavailable"), flags(lastReport().first))
        engine(sealKeys()).prepare(needed = false)
        env.now += Engine.HOUR_MS
        engine(sealKeys()).prepare(needed = false)
        assertTrue(state.load().attestUnsupported)
        assertEquals("the plain key was never replaced", plain, pointedKey())
        assertEquals(1, keystore.keys.size)
        assertEquals(0, server.count("attest"))
    }

    @Test
    fun keystoreAttestNeededReplacesTheKeyThroughThePendingSlot() = runBlocking {
        val k1 = attestedFirstKey()
        val e = engine(sealKeys())
        e.prepare(needed = false)
        server.identifyAnswer = { FakeServer.ok("""{"requestId":"dre_2","visitorId":"tqv_2","confidence":0.5,"attest":"needed"}""") }
        e.identify("sign_in", 5000)
        // attest:"needed" attests a new key in the background: wait for that work.
        settle()
        assertEquals(k1, sealedBy(lastReport().second))
        assertEquals(2, server.count("attest"))
        val k2 = attestedKeys().last()
        assertEquals(k2, pointedKey())
        assertEquals(KeystoreSealKey.ALIAS, sealPointer())
        assertEquals(listOf(KeystoreSealKey.ALIAS_NEXT), keystore.deleted)
        assertEquals(tagOf(k2), state.load().attestedFor)
    }

    // A second configure (another site key) runs a second Engine over the same Keystore, pointer and state.

    @Test
    fun keystoreTwoEnginesNeverInterleaveTheirKeyWork() = runBlocking {
        val otherSiteKey = "tqpk_" + "B".repeat(32)
        val other = Engine(
            siteKey = otherSiteKey,
            apiBase = "https://api.touchque.com",
            api = Api("https://api.touchque.com", otherSiteKey, server),
            keys = sealKeys(),
            state = state,
            env = env,
            scope = CoroutineScope(work + Dispatchers.Unconfined),
            io = Dispatchers.Unconfined,
            reportKey = ReportKey(rk.getString("kid"), Bytes.fromB64url(rk.getString("publicX963B64url"))),
            version = "1.0.0",
        )
        var worker: Thread? = null
        var waited = false
        var generatedDuringAttest = -1
        server.attestScript += {
            // The second engine's warm-up while the first one attests: it must wait for the key work lock (its first
            // step), so its thread parks there; without the lock it would run to its end at once.
            worker = Thread { runBlocking { other.prepare(needed = false) } }.also { it.start() }
            waited = awaitParkedOrEnded(worker!!)
            generatedDuringAttest = keystore.generated.size
            FakeServer.ok("""{"attested":true}""")
        }
        engine(sealKeys()).prepare(needed = false)
        worker!!.join()
        settle()
        assertTrue("the second engine waited for the first one's attest", waited)
        assertEquals("no key work of the second engine during the first one's attest", 1, generatedDuringAttest)
        assertEquals(2, server.count("attest"))
        // The second engine then attested its own key for its workspace; keys, pointer and state agree.
        val last = attestedKeys().last()
        assertEquals(last, pointedKey())
        assertEquals(1, keystore.keys.size)
        assertEquals("$last|https://api.touchque.com|$otherSiteKey", state.load().attestedFor)
    }

    @Test
    fun aRetiredEngineDoesNoMoreKeyWork() = runBlocking {
        val e = engine(sealKeys())
        e.retire()
        e.prepare(needed = false)
        assertEquals(0, server.requests.size)
        assertEquals(0, keystore.generated.size)
    }

    // Review of 2d15c66: the replaced key left by a failed delete, sign errors that never pass, an unreadable state
    // file, and identify after a reconfigure.

    @Test
    fun keystoreALeftoverOldKeyAndAPointerReadFaultNeverCostTheAttestedKey() = runBlocking {
        val k1 = attestedFirstKey()
        val e = engine(sealKeys())
        e.prepare(needed = false)
        // attest:"needed" replaces K1 with K2; the delete of K1 fails (a busy Keystore), so K1 stays in the other slot.
        keystore.faults.fail("delete", times = 1, after = 1)
        server.identifyAnswer = { FakeServer.ok("""{"requestId":"dre_2","visitorId":"tqv_2","confidence":0.5,"attest":"needed"}""") }
        e.identify("sign_in", 5000)
        settle()
        server.identifyAnswer = { FakeServer.ok("""{"requestId":"dre_1","visitorId":"tqv_1","confidence":0.93}""") }
        val k2 = attestedKeys().last()
        assertNotEquals(k1, k2)
        assertEquals(k2, pointedKey())
        assertEquals(k1, keystore.thumbprintOf(KeystoreSealKey.ALIAS_NEXT))
        assertEquals(tagOf(k2), state.load().attestedFor)
        val attests = server.count("attest")

        // The next start: one read of the pointer fails (EMFILE).
        sealFiles.faults.fail("read", times = 1)
        val f = engine(sealKeys())
        f.prepare(needed = false)
        f.identify("sign_in", 5000)
        settle()
        lastReport().second?.let { assertEquals("never sealed by the replaced key", k2, sealedBy(it)) }
        assertEquals("the pointer is never rewritten on a read fault", KeystoreSealKey.ALIAS, sealPointer())
        // And the start after it.
        val g = engine(sealKeys())
        g.prepare(needed = false)
        g.identify("sign_in", 5000)
        settle()
        assertEquals("no extra attest", attests, server.count("attest"))
        assertEquals("the attested key is kept", k2, keystore.thumbprintOf(KeystoreSealKey.ALIAS))
        assertEquals(k2, sealedBy(lastReport().second))
    }

    @Test
    fun keystoreAKeyThatKeepsFailingWithAnErrorThatMayPassIsRepairedAfterADay() = runBlocking {
        val k1 = attestedFirstKey()
        val alias = sealPointer()!!
        // Before Android 13, a key blob the Keystore can no longer use can come as an InvalidKeyException that does not
        // say it is permanent.
        keystore.brokenError = { java.security.InvalidKeyException("Keystore operation failed", ProviderException("INVALID_KEY_BLOB")) }
        keystore.broken += alias
        val e = engine(sealKeys())
        e.prepare(needed = false)
        e.identify("sign_in", 5000)
        settle()
        assertNull(lastReport().second)
        env.now += Engine.HOUR_MS
        e.identify("sign_in", 5000)
        settle()
        assertNull(lastReport().second)
        assertEquals("not within the first day", emptyList<String>(), keystore.deleted)
        env.now += Engine.DAY_MS
        e.identify("sign_in", 5000)
        // The replacement is attested in the background: wait for that work.
        settle()
        val seal = lastReport().second
        assertNotNull("a key that kept failing for a day is replaced", seal)
        assertNotEquals(k1, sealedBy(seal))
        assertTrue(alias in keystore.deleted)
        assertEquals(tagOf(pointedKey()!!), state.load().attestedFor)
    }

    @Test
    fun keystoreAnUnreadableStateFileNeverReplacesTheKey() = runBlocking {
        val stateFolder = File(tmp.root, "state")
        val fileState = FileStateStore(lazy { stateFolder })
        engine(sealKeys(), fileState).prepare(needed = false)
        val k1 = attestedKeys().single()
        assertEquals(tagOf(k1), fileState.load().attestedFor)
        // The state file cannot be read (here: a folder in its place).
        val file = File(stateFolder, "attest.properties")
        assertTrue(file.delete())
        assertTrue(file.mkdirs())
        val requests = server.requests.size
        val f = engine(sealKeys(), fileState)
        f.prepare(needed = false)
        assertEquals("no attest on a state that cannot be read", requests, server.requests.size)
        assertEquals(emptyList<String>(), keystore.deleted)
        f.identify("sign_in", 5000)
        assertEquals(k1, sealedBy(lastReport().second))
        assertEquals(1, keystore.keys.size)
    }

    @Test
    fun keystoreIdentifyAfterAReconfigureNeverWaitsForTheOldEnginesAttest() = runBlocking {
        rejectedFirstKeyBeforeAnOsUpdate()
        var waitedForTheKey = true
        var answer: EngineIdentification? = null
        server.attestScript += {
            // A configure while the old engine attests (it holds the key work lock until this attest answers): the new
            // engine has a key already. Over fakes and Unconfined, identify never suspends unless it waits for the key
            // (here up to half of its timeout, 5 minutes); its warm-up waits for the lock without holding the thread.
            // So the thread either ends with the answer, or parks in that wait.
            val worker = Thread {
                runBlocking {
                    val b = engine(sealKeys())
                    b.start()
                    answer = b.identify("sign_in", 600_000)
                }
            }
            worker.start()
            waitedForTheKey = awaitParkedOrEnded(worker)
            if (!waitedForTheKey) worker.join()
            FakeServer.ok("""{"attested":true}""")
        }
        engine(sealKeys()).prepare(needed = false)
        assertFalse("identify waited for the old engine's attest", waitedForTheKey)
        assertEquals(EngineIdentification("dre_1", "tqv_1", 0.93), answer)
        settle()
    }

    /** An identify on its own thread (as an app calls it while the key work runs); a failure is kept in [failures]. */
    private fun identifyOnAnotherThread(e: Engine, failures: ConcurrentLinkedQueue<Throwable>): Thread =
        Thread {
            try {
                runBlocking { e.identify("sign_in", 600_000) }
            } catch (t: Throwable) {
                failures += t
            }
        }.also { it.start() }

    /**
     * Spins (no sleep) until [thread] has ended or [waiting] says it waits for a lock. Fails after [WAIT_LIMIT_MS]
     * (a deadlock fails the test instead of hanging it).
     */
    private fun awaitEndedOrWaiting(thread: Thread, waiting: (Thread) -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_LIMIT_MS)
        while (thread.isAlive && !waiting(thread)) {
            if (System.nanoTime() - deadline > 0) throw AssertionError("${thread.name} neither ended nor waited for the lock: ${thread.stackTrace.toList()}")
            Thread.yield()
        }
    }

    /** Waits for [thread] to end; fails after [WAIT_LIMIT_MS]. */
    private fun awaitEnded(thread: Thread) {
        thread.join(WAIT_LIMIT_MS)
        if (thread.isAlive) throw AssertionError("${thread.name} did not end: ${thread.stackTrace.toList()}")
    }

    /** [thread] waits for the state file's lock (not for another monitor, such as RaceKeys'). */
    private fun waitsForTheStateFile(thread: Thread) =
        thread.state == Thread.State.BLOCKED && thread.stackTrace.firstOrNull()?.className?.startsWith(FileStateStore::class.java.name) == true

    /**
     * A change of the attest state by the key work and a sign-failure record of identify, at the same time: identify
     * runs on another thread exactly when the key work has read the state for the [at]th time (the read its change is
     * made from) and has not written it yet. [script] sets how the key work's attest ends (by default a 503 on its
     * challenge, a failure that may pass); [promoteFails]: the new key's pointer cannot be written. Both changes must
     * stay: [signs] says whether identify's signature works (it then clears the record) or fails with an error that
     * may pass (it then counts one more report). The current key failed to seal one report before and, unless
     * [before] changes that state, never completed an attest.
     */
    private fun keyWorkRacesIdentify(
        signs: Boolean,
        at: Int = 2,
        promoteFails: Boolean = false,
        before: (AttestState) -> AttestState = { it },
        script: () -> Unit = { server.challengeScript += { FakeServer.status(503, "unavailable") } },
    ): Pair<AttestState, List<Throwable>> = runBlocking {
        val raceKeys = RaceKeys(keys)
        keys.generate(null)
        keys.promote()
        val thumbprint = keys.thumbprint()
        val raceState = InterleavingState()
        raceState.save(before(AttestState(signFailingKey = thumbprint, signFailures = 1, signFailingSince = env.now)))
        script()
        val e = engine(raceKeys, raceState)
        val failures = ConcurrentLinkedQueue<Throwable>()
        val identifies = mutableListOf<Thread>()
        raceKeys.signFails = !signs
        raceKeys.promoteFails = promoteFails
        raceState.watched = Thread.currentThread()
        // Read 1 decides the attest; read [at] is the one the key work's change is made from.
        raceState.afterWatchedRead = { n ->
            if (n == at) {
                val t = identifyOnAnotherThread(e, failures)
                identifies += t
                awaitEndedOrWaiting(t) { raceState.lock.hasQueuedThread(it) }
            }
        }
        e.prepare(needed = false)
        raceState.watched = null
        identifies.forEach(::awaitEnded)
        settle()
        assertEquals("identify ran during the key work's change", 1, identifies.size)
        assertEquals("the key work tried its attest", 1, server.count("challenge") - server.count("report"))
        raceState.load() to failures.toList()
    }

    /** identify's sign failure is counted on top of the record from before: [count] reports for the current key. */
    private fun assertSignFailureKept(s: AttestState, failures: List<Throwable>, count: Int = 2) {
        assertEquals(emptyList<Throwable>(), failures)
        assertEquals("identify's sign failure is counted", count, s.signFailures)
        assertEquals(keys.thumbprint(), s.signFailingKey)
    }

    @Test
    fun aSignFailureCountedWhileTheKeyWorkCountsItsFailureIsNeverLost() {
        val (s, failures) = keyWorkRacesIdentify(signs = false)
        assertSignFailureKept(s, failures)
        assertEquals("the key work's failure is counted", 1, s.failures)
    }

    @Test
    fun aSignFailureCountedWhileTheKeyWorkCountsAKeystoreFailureIsNeverLost() {
        val (s, failures) = keyWorkRacesIdentify(signs = false) { keys.failures += ProviderException("Failed to generate key pair") }
        assertSignFailureKept(s, failures)
        assertEquals("the Keystore failure is counted", 1, s.keystoreFailures)
        assertTrue(s.attestUnavailable)
    }

    @Test
    fun aSignFailureCountedWhileTheKeyWorkHonoursRetryAfterIsNeverLost() {
        val (s, failures) = keyWorkRacesIdentify(signs = false) {
            server.challengeScript += { FakeServer.status(429, "rate_limited", retryAfterMs = 30_000) }
        }
        assertSignFailureKept(s, failures)
        assertEquals("Retry-After is kept", env.now + 30_000, s.retryAfterUntil)
    }

    @Test
    fun aSignFailureCountedWhileTheKeyWorkBacksOffARefusedAttestIsNeverLost() {
        val (s, failures) = keyWorkRacesIdentify(signs = false) { server.attestScript += { FakeServer.status(400, "attest_invalid") } }
        assertSignFailureKept(s, failures)
        assertEquals("the refusal's back-off is kept", env.now + Engine.DAY_MS, s.backoffUntil)
    }

    @Test
    fun aSignFailureCountedWhileANewKeyCannotBeSavedIsNeverLost() {
        // Reads: 1 decides the attest, 2 is the completed attest's, 3 the failed promotion's change. The current key stays.
        val (s, failures) = keyWorkRacesIdentify(signs = false, at = 3, promoteFails = true) {}
        assertSignFailureKept(s, failures)
        assertTrue("the key that could not be saved is recorded", s.keyNotSaved)
        assertEquals(1, s.failures)
        assertNull(s.completedFor)
    }

    @Test
    fun aSignFailureCountedWhileARejectedNewKeyIsDroppedIsNeverLost() {
        // The current key's attest completed on an older build: an OS update tests it again, Touchque rejects the new
        // key, and the current one stays. Reads: 1 decides the attest, 2 is the completed attest's, 3 its change.
        val (s, failures) = keyWorkRacesIdentify(
            signs = false,
            at = 3,
            before = { it.copy(completedFor = tagOf(keys.thumbprint()), completedBuild = "an older build") },
        ) { server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") } }
        assertSignFailureKept(s, failures)
        assertEquals("the attest is recorded", env.buildId, s.completedBuild)
        assertEquals(tagOf(keys.thumbprint()), s.completedFor)
        assertEquals(env.now + Engine.DAY_MS, s.backoffUntil)
    }

    @Test
    fun aSignFailureCountedWhileAnAttestedKeyReplacesTheCurrentOneIsNeverLost() {
        // Reads: 1 decides the attest, 2 is the completed attest's, 3 the promotion's, 4 the answer's change. identify
        // runs once the new key is the current one: its failure starts a record for that key.
        val (s, failures) = keyWorkRacesIdentify(signs = false, at = 4) {}
        assertSignFailureKept(s, failures, count = 1)
        assertEquals("the new key is attested", tagOf(keys.thumbprint()), s.attestedFor)
        assertEquals(tagOf(keys.thumbprint()), s.completedFor)
    }

    @Test
    fun aGoodSignatureWhileTheKeyWorkCountsItsFailureClearsTheRecordForGood() {
        val (s, failures) = keyWorkRacesIdentify(signs = true)
        assertEquals(emptyList<Throwable>(), failures)
        assertEquals("the key work's failure is counted", 1, s.failures)
        assertNull("a good signature clears the record", s.signFailingKey)
        assertEquals(0, s.signFailures)
        assertEquals(0L, s.signFailingSince)
    }

    @Test
    fun keystoreASignFailureCountedWhileAnAttestCompletesIsNeverLostInTheStateFile() = runBlocking {
        // The real state file: an attest that completes (here the new key is rejected and dropped) while identify, on
        // another thread, counts a sign failure of the current key in the same file. identify runs while the new key
        // is dropped: after the attest read the state, before it records the answer. Its record must stay, so the
        // answer is written onto the state as it is then, never onto the one read before.
        val fileState = FileStateStore(lazy { File(tmp.root, "state") })
        val raceKeys = RaceKeys(keys)
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        val e = engine(raceKeys, fileState)
        e.prepare(needed = false)
        val first = keys.thumbprint()
        fileState.update { it.copy(signFailingKey = first, signFailures = 1, signFailingSince = env.now) }
        env.now += Engine.DAY_MS + 1
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        val failures = ConcurrentLinkedQueue<Throwable>()
        val identifies = mutableListOf<Thread>()
        raceKeys.signFails = true
        raceKeys.beforeDiscard = {
            raceKeys.beforeDiscard = {}
            val t = identifyOnAnotherThread(e, failures)
            identifies += t
            awaitEndedOrWaiting(t, ::waitsForTheStateFile)
        }
        e.prepare(needed = true)
        identifies.forEach(::awaitEnded)
        settle()
        assertEquals(emptyList<Throwable>(), failures.toList())
        assertEquals("identify ran while the attest completed", 1, identifies.size)
        assertEquals(2, server.count("attest"))
        assertEquals("the known key stays", first, keys.thumbprint())
        val s = fileState.load()
        assertEquals("the attest's answer is kept", tagOf(first), s.completedFor)
        assertEquals(env.now + Engine.DAY_MS, s.backoffUntil)
        assertEquals("identify's sign failure is kept", 2, s.signFailures)
        assertEquals(first, s.signFailingKey)
    }

    @Test
    fun aGoodSignatureClearsASignFailureAnotherIdentifyCountedAfterItReadTheState() = runBlocking {
        // Two identify calls at once: this one reads the state (no record), another one counts a sign failure of the
        // same key, then this one signs. The good signature comes last: the record is cleared.
        val raceKeys = RaceKeys(keys)
        keys.generate(null)
        keys.promote()
        val t = tagOf(keys.thumbprint())
        val inner = MemoryStateStore(AttestState(attestedFor = t, completedFor = t, completedBuild = env.buildId))
        val raceState = InterleavingState(inner)
        val e = engine(raceKeys, raceState)
        e.prepare(needed = false)
        assertEquals("the key is attested: no key work", 0, server.requests.size)
        val failures = ConcurrentLinkedQueue<Throwable>()
        raceState.watched = Thread.currentThread()
        // Read 1 is this identify's, before it signs.
        raceState.afterWatchedRead = { n ->
            if (n == 1) {
                raceKeys.signFails = true
                awaitEnded(identifyOnAnotherThread(e, failures))
                raceKeys.signFails = false
                assertEquals("the other identify counted its sign failure", 1, inner.load().signFailures)
            }
        }
        e.identify("sign_in", 600_000)
        raceState.watched = null
        settle()
        assertEquals(emptyList<Throwable>(), failures.toList())
        assertEquals(2, server.count("report"))
        assertNotNull("this identify's report is sealed", lastReport().second)
        val s = raceState.load()
        assertNull("the good signature clears the record", s.signFailingKey)
        assertEquals(0, s.signFailures)
        assertEquals(0L, s.signFailingSince)
    }

    @Test
    fun aRejectedNewKeyIsRecordedWhenTheStateFileCannotBeReadAgainForTheWrite() = runBlocking {
        // An attest of a new key that Touchque rejects: the attest read the state, then the read for its write fails
        // (too many open files). The answer is recorded all the same (onto the state the attest read, as 1.0.1 did),
        // so the next start does not attest again.
        val files = FaultyPointerFiles()
        val fileState = FileStateStore(lazy { File(tmp.root, "state") }, files)
        val raceKeys = RaceKeys(keys)
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        engine(raceKeys, fileState).prepare(needed = false)
        val first = keys.thumbprint()
        env.now += Engine.DAY_MS + 1
        env.buildId = "google/husky/husky:15/BP1A.250305.019/13003188:user/release-keys|2025-03-05"
        server.attestScript += { FakeServer.ok("""{"attested":false,"reason":"software_key"}""") }
        raceKeys.beforeDiscard = {
            raceKeys.beforeDiscard = {}
            files.faults.fail("read", times = 1)
        }
        engine(raceKeys, fileState).prepare(needed = false)
        assertEquals(2, server.count("attest"))
        assertEquals("the known key stays", first, keys.thumbprint())
        val s = fileState.load()
        assertEquals("the OS update's attest is recorded", env.buildId, s.completedBuild)
        assertEquals(env.now + Engine.DAY_MS, s.backoffUntil)
        assertEquals(tagOf(first), s.completedFor)
        engine(raceKeys, fileState).prepare(needed = false)
        assertEquals("no attest again", 2, server.count("attest"))
    }

    @Test
    fun aFirstKeysAttestIsRecordedWhenTheStateFileCannotBeReadAgainForTheWrite() = runBlocking {
        // Reads: 1 decides the attest, 2 is the first key's promotion, 3 the completed attest's; the 4th, for the
        // answer's write, fails. The answer is recorded all the same (onto the state read 3 gave, as 1.0.1 did).
        val files = FaultyPointerFiles()
        val fileState = FileStateStore(lazy { File(tmp.root, "state") }, files)
        files.faults.fail("read", times = 1, after = 3)
        engine(keys, fileState).prepare(needed = false)
        assertEquals(1, server.count("attest"))
        assertEquals(4, files.faults.calls["read"])
        val s = fileState.load()
        assertEquals("the attested key is recorded", tagOf(keys.thumbprint()), s.attestedFor)
        assertEquals(tagOf(keys.thumbprint()), s.completedFor)
    }

    /**
     * Waits (on real state, not on time) until [thread] has ended (false) or is parked in runBlocking because the
     * coroutine it runs suspended (true). [timeout] bounds the wait.
     */
    private fun awaitParkedOrEnded(thread: Thread): Boolean {
        while (true) {
            when (thread.state) {
                Thread.State.TERMINATED -> return false
                Thread.State.WAITING, Thread.State.TIMED_WAITING ->
                    if (thread.stackTrace.any { it.methodName == "joinBlocking" }) return true
                else -> {}
            }
            Thread.sleep(1)
        }
    }

    private fun flags(body: JSONObject): List<String> = body.getJSONObject("s").getJSONArray("app").let { a -> (0 until a.length()).map(a::getString) }

    /** The last report sent: its body and seal (null when unsealed); the seal is checked against the body. */
    private fun lastReport(): Pair<JSONObject, JSONObject?> {
        val tqe1 = server.requests.last { it.has("report") }.getString("report")
        val report = JSONObject(openEnvelope(tqe1, rk.getString("privateScalarHex")))
        assertEquals(1, report.getInt("v"))
        val bodyText = report.getString("body")
        assertTrue(bodyText.length <= Report.MAX_BODY_CHARS)
        val body = JSONObject(bodyText)
        // The body is in canonical form.
        assertEquals(bodyText, CanonicalJson.write(plain(body)))
        val seal = report.optJSONObject("seal") ?: return body to null
        val jwk = seal.getJSONObject("jwk")
        val point = byteArrayOf(4) + Bytes.fromB64url(jwk.getString("x")) + Bytes.fromB64url(jwk.getString("y"))
        val message = Report.sealMessage(seal.getString("aud"), seal.getLong("iat"), seal.getString("nonce"), bodyText)
        assertTrue("the seal verifies", verifyP1363(point, message.toByteArray(), Bytes.fromB64url(seal.getString("sig"))))
        return body to seal
    }
}
