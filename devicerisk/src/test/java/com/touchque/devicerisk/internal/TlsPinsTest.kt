package com.touchque.devicerisk.internal

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * TLS pinning: exactly the root keys and hosts of fixtures/mobile-tls-pins.json
 * (the list the Touchque 2FA mobile SDKs and the iOS SDK pin too), for
 * touchque.com and every subdomain; the platform's trust first; no fail-open.
 */
class TlsPinsTest {
    /** The six root keys, by key and name (fixtures/mobile-tls-pins.json names the same; a test checks it). */
    private val expected = mapOf(
        "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=" to "ISRG Root X1",
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=" to "ISRG Root X2",
        "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=" to "ISRG Root YE",
        "fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=" to "ISRG Root YR",
        "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=" to "GTS Root R1",
        "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=" to "GTS Root R4",
    )

    @Test
    fun theCodePinsExactlyTheSixRootKeys() {
        assertEquals(expected, TlsPins.pins)
    }

    /** The shared pin file, fixtures/mobile-tls-pins.json (the 2FA mobile SDKs and the iOS SDK check it too). */
    private val fixture by lazy { Fixtures.json("mobile-tls-pins.json") }

    private fun strings(a: JSONArray) = (0 until a.length()).map { a.getString(it) }

    @Test
    fun theCodePinsExactlyTheFixturesKeys() {
        val pins = fixture.getJSONArray("pins")
        val fromFile = (0 until pins.length()).map { pins.getJSONObject(it).let { p -> p.getString("spkiSha256") to p.getString("name") } }
        assertEquals("no key twice", fromFile.size, fromFile.map { it.first }.toSet().size)
        assertEquals(fromFile.map { it.first }.toSet(), TlsPins.pins.keys)
        assertEquals(fromFile.toMap(), TlsPins.pins)
        assertEquals(expected, fromFile.toMap())
    }

    @Test
    fun theFixturesHostsArePinnedAndNoOthers() {
        assertEquals(listOf("touchque.com", "**.touchque.com"), strings(fixture.getJSONArray("hosts")))
        val examples = fixture.getJSONObject("hostExamples")
        val pinned = strings(examples.getJSONArray("pinned"))
        val notPinned = strings(examples.getJSONArray("notPinned"))
        assertTrue(pinned.isNotEmpty() && notPinned.isNotEmpty())
        for (host in pinned) {
            assertTrue(host, TlsPins.isPinned(host))
            assertTrue("in any case: $host", TlsPins.isPinned(host.uppercase()))
            assertTrue("with the root dot: $host", TlsPins.isPinned("$host."))
        }
        for (host in notPinned) assertFalse(host, TlsPins.isPinned(host))
    }

    @Test
    fun touchqueComAndEverySubdomainArePinnedAndNothingElse() {
        for (host in listOf("touchque.com", "api.touchque.com", "eu.api.touchque.com", "API.Touchque.COM", "api.touchque.com.")) {
            assertTrue(host, TlsPins.isPinned(host))
        }
        for (host in listOf("example.com", "nottouchque.com", "touchque.com.example.com", "touchque.co", "localhost", "127.0.0.1", "[::1]", "10.0.2.2")) {
            assertFalse(host, TlsPins.isPinned(host))
        }
    }

    /** CA certificates of the JDK's trust store. */
    private fun roots(): List<X509Certificate> {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first().acceptedIssuers.toList()
    }

    private val platform = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    /** A trust manager whose platform evaluation "validates" [validated] (or throws). */
    private fun manager(validated: () -> List<X509Certificate>, seen: MutableList<String> = mutableListOf()) =
        PinningTrustManager("api.touchque.com", platform) { _, _, host -> seen += host; validated() }

    @Test
    fun aValidatedChainThroughAPinnedRootPasses() {
        // ISRG Root X1, X2 and GTS Root R1, R4 are in every recent JDK.
        val pinned = roots().filter { TlsPins.spkiSha256(it) in TlsPins.pins }
        assertTrue("the JDK trusts some of the pinned roots", pinned.size >= 2)
        val other = roots().first { TlsPins.spkiSha256(it) !in TlsPins.pins }
        for (root in pinned) {
            val seen = mutableListOf<String>()
            // The pinned key may be anywhere in the validated chain, here above another certificate.
            manager({ listOf(other, root) }, seen).checkServerTrusted(arrayOf(other), "ECDHE_ECDSA")
            assertEquals(listOf("api.touchque.com"), seen)
        }
    }

    @Test
    fun aValidatedChainWithoutAPinnedKeyIsRefused() {
        val others = roots().filter { TlsPins.spkiSha256(it) !in TlsPins.pins }.take(3)
        val e = assertThrows(PinMismatchCertificateException::class.java) {
            manager({ others }).checkServerTrusted(others.toTypedArray(), "ECDHE_RSA")
        }
        assertTrue(isPinMismatch(SSLHandshakeException("handshake failed").apply { initCause(e) }))
        assertTrue(isPinMismatch(TlsPinMismatchException(e)))
    }

    @Test
    fun theServersOwnChainIsNotEnoughThePlatformMustValidateIt() {
        val pinned = roots().first { TlsPins.spkiSha256(it) in TlsPins.pins }
        // The server sends a pinned root, but the platform does not trust the chain: refused, not a pin mismatch.
        val e = assertThrows(CertificateException::class.java) {
            manager({ throw CertificateException("untrusted") }).checkServerTrusted(arrayOf(pinned), "ECDHE_RSA")
        }
        assertFalse(e is PinMismatchCertificateException)
        assertFalse(isPinMismatch(SSLHandshakeException("untrusted").apply { initCause(e) }))
        // The pins are checked on what the platform validated, not on what the server sent.
        val other = roots().first { TlsPins.spkiSha256(it) !in TlsPins.pins }
        assertThrows(PinMismatchCertificateException::class.java) {
            manager({ listOf(other) }).checkServerTrusted(arrayOf(pinned), "ECDHE_RSA")
        }
        // Nothing to check is a refusal too.
        assertThrows(CertificateException::class.java) { manager({ listOf(pinned) }).checkServerTrusted(emptyArray(), "ECDHE_RSA") }
        assertThrows(CertificateException::class.java) { manager({ listOf(pinned) }).checkServerTrusted(null, "ECDHE_RSA") }
        assertFalse(isPinMismatch(IOException("Connection reset")))
    }

    @Test
    fun onlyTouchqueHostsGetThePinnedSocketFactoryAndLocalTestServersAreExempt() {
        val made = mutableListOf<String>()
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val factories = PinnedFactories { host -> made += host; factory }
        assertSame(factory, factories.forHost("api.touchque.com"))
        assertSame(factory, factories.forHost("API.touchque.com"))
        assertSame(factory, factories.forHost("eu.api.touchque.com"))
        assertEquals("one factory per host", listOf("api.touchque.com", "eu.api.touchque.com"), made)
        for (host in listOf("localhost", "127.0.0.1", "[::1]", "::1", "10.0.2.2", "api.example.com")) {
            assertNull(host, factories.forHost(host))
        }
    }

    @Test
    fun theRealSocketFactoryIsBuiltWithThePlatformTrust() {
        // Builds an SSLContext around the pinning trust manager (no connection is made).
        val factory = pinnedSocketFactory("api.touchque.com", platformTrustManager()) { _, _, _ -> emptyList() }
        assertTrue(factory.supportedCipherSuites.isNotEmpty())
    }

    @Test
    fun aPlainHttpUrlToAPinnedHostIsRefused() {
        val transport = UrlConnectionTransport("TouchqueDeviceRisk-Android/test") { error("no TLS for http") }
        assertThrows(IOException::class.java) { transport.post("http://api.touchque.com/device-risk/identify", "{}", 1000) }
    }
}
