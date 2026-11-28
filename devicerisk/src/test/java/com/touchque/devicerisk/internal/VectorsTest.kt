package com.touchque.devicerisk.internal

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.interfaces.ECPublicKey

/**
 * The SDK reproduces fixtures/device-risk-mobile-vectors.json byte for
 * byte: the body, the seal message, the report JSON, the tqe1 envelope, HKDF,
 * DER to P1363, the 32-byte JWK coordinates and the attest challenge.
 */
class VectorsTest {
    private val v = Vectors.json

    @Test
    fun androidBodyIsBuiltByteForByte() {
        val r = Vectors.obj("reports.android")
        val o = r.getJSONObject("body").getJSONObject("object")
        val t = o.getJSONObject("t")
        val traits = Traits(
            formFactor = t.getString("pf"),
            timeZone = t.getString("tz"),
            timeZoneOffset = t.getInt("tzo"),
            languages = (0 until t.getJSONArray("lang").length()).map { t.getJSONArray("lang").getString(it) },
            screen = t.getString("scr"),
            density = t.getDouble("dpr"),
        )
        val app = o.getJSONObject("s").getJSONArray("app")
        // Flags in another order, plus one the server does not accept: the SDK sorts and filters.
        val flags = (0 until app.length()).map { app.getString(it) }.reversed() + "not_a_flag"
        val body = Report.body(
            purpose = o.getString("p"),
            packageName = o.getString("aud").removePrefix("android-app:"),
            iat = o.getLong("iat"),
            nonce = o.getString("nonce"),
            sid = o.getString("sid"),
            aid = Report.aidOf(o.getString("aid").removePrefix("and:").uppercase()),
            challenge = o.getString("ch"),
            version = o.getString("tv"),
            traits = traits,
            flags = flags,
            ms = o.getLong("ms"),
        )
        val text = CanonicalJson.write(body)
        assertEquals(r.getJSONObject("body").getString("text"), text)
        assertEquals(r.getJSONObject("body").getString("sha256B64url"), Bytes.b64url(Bytes.sha256(text)))

        val seal = r.getJSONObject("seal")
        val message = Report.sealMessage(Report.aud("com.example.shop"), o.getLong("iat"), o.getString("nonce"), text)
        assertEquals(seal.getString("message"), message)
        assertEquals(seal.getString("messageSha256Hex"), Bytes.hex(Bytes.sha256(message)))

        val sealKey = Vectors.obj("sealKeys.android")
        val publicX963 = Bytes.fromB64url(sealKey.getString("publicX963B64url"))
        val sig = Bytes.fromB64url(seal.getString("sigP1363B64url"))
        assertTrue(verifyP1363(publicX963, message.toByteArray(), sig))
        assertArrayEquals(sig, P256.derToP1363(Bytes.fromHex(seal.getString("sigDerHex"))))

        val jwk = P256.jwkOfX963(publicX963)
        assertEquals(seal.getJSONObject("jwk").getString("x"), jwk.x)
        assertEquals(seal.getJSONObject("jwk").getString("y"), jwk.y)
        assertEquals(sealKey.getString("thumbprint"), jwk.thumbprint)

        val report = Report.json(text, Report.seal(jwk, o.getString("aud"), o.getLong("iat"), o.getString("nonce"), sig))
        assertEquals(r.getString("report"), report)
    }

    @Test
    fun iosBodyAndReportCanonicalForm() {
        // The same canonical writer over the iOS body (dpr 3 is written without a fraction).
        val r = Vectors.obj("reports.ios")
        val text = CanonicalJson.write(plain(r.getJSONObject("body").getJSONObject("object")))
        assertEquals(r.getJSONObject("body").getString("text"), text)
        assertEquals(r.getString("report"), CanonicalJson.write(mapOf("v" to 1, "body" to text, "seal" to plain(r.getJSONObject("seal").getJSONObject("object")))))
    }

    @Test
    fun envelopesByteForByte() {
        val rk = v.getJSONObject("reportKey")
        val reportKey = ReportKey(rk.getString("kid"), Bytes.fromB64url(rk.getString("publicX963B64url")))
        val cases = v.getJSONObject("envelope").getJSONArray("cases")
        assertEquals(2, cases.length())
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val eph = keyPairOf(c.getString("ephemeralPrivateScalarHex"), Bytes.fromB64url(c.getString("ephemeralPublicX963B64url")))
            val tqe1 = Envelope.seal(c.getString("plaintext"), reportKey, eph, Bytes.fromB64url(c.getString("ivB64url")))
            assertEquals(c.getString("name"), c.getString("tqe1"), tqe1)
            assertEquals(c.getString("plaintext"), openEnvelope(tqe1, rk.getString("privateScalarHex")))
        }
        assertEquals(Vectors.obj("reports.android").getString("report"), cases.getJSONObject(1).getString("plaintext"))
    }

    @Test
    fun productionReportKeyIsTheWebTagKey() {
        val p = v.getJSONObject("productionReportKey")
        assertEquals(p.getString("kid"), ReportKey.PRODUCTION.kid)
        assertEquals(p.getString("publicX963B64url"), Bytes.b64url(ReportKey.PRODUCTION.publicX963))
        // A random envelope to it has the expected shape and length.
        val tqe1 = Envelope.seal("{}", ReportKey.PRODUCTION)
        assertTrue(tqe1, Regex("^tqe1\\.9d8a2f55\\.[A-Za-z0-9_-]{87}\\.[A-Za-z0-9_-]{16}\\.[A-Za-z0-9_-]+$").matches(tqe1))
    }

    @Test
    fun hkdfRfc5869AndEnvelopeCases() {
        val rfc = v.getJSONObject("hkdf").getJSONArray("rfc5869")
        assertEquals(3, rfc.length())
        for (i in 0 until rfc.length()) {
            val c = rfc.getJSONObject(i)
            val prk = Hkdf.extract(Bytes.fromHex(c.getString("saltHex")), Bytes.fromHex(c.getString("ikmHex")))
            assertEquals(c.getString("name"), c.getString("prkHex"), Bytes.hex(prk))
            val okm = Hkdf.derive(Bytes.fromHex(c.getString("ikmHex")), Bytes.fromHex(c.getString("saltHex")), Bytes.fromHex(c.getString("infoHex")), c.getInt("length"))
            assertEquals(c.getString("name"), c.getString("okmHex"), Bytes.hex(okm))
        }
        val env = v.getJSONObject("hkdf").getJSONArray("envelope")
        for (i in 0 until env.length()) {
            val c = env.getJSONObject(i)
            val okm = Hkdf.derive(Bytes.fromHex(c.getString("ikmHex")), Bytes.fromHex(c.getString("saltHex")), c.getString("infoUtf8").toByteArray(), c.getInt("length"))
            assertEquals(c.getString("name"), c.getString("okmHex"), Bytes.hex(okm))
        }
    }

    @Test
    fun derToP1363Padding() {
        val d = v.getJSONObject("derP1363")
        val pub = P256.publicKey(byteArrayOf(4) + Bytes.fromB64url(d.getJSONObject("publicJwk").getString("x")) + Bytes.fromB64url(d.getJSONObject("publicJwk").getString("y")))
        val cases = d.getJSONArray("cases")
        assertEquals(4, cases.length())
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val p1363 = P256.derToP1363(Bytes.fromHex(c.getString("derHex")))
            assertEquals(c.getString("name"), c.getString("p1363Hex"), Bytes.hex(p1363))
            assertEquals(64, p1363.size)
            assertTrue(c.getString("name"), verifyP1363(P256.x963(pub as ECPublicKey), c.getString("message").toByteArray(), p1363))
        }
    }

    @Test
    fun ownSignaturesConvertAndVerify() {
        // The Keystore signs with random nonces: many DER signatures, every one a 64-byte P1363 that verifies.
        val sealKey = Vectors.obj("sealKeys.android")
        val private = P256.privateKey(Bytes.fromHex(sealKey.getString("privateScalarHex")))
        val publicX963 = Bytes.fromB64url(sealKey.getString("publicX963B64url"))
        repeat(200) { i ->
            val message = "message $i".toByteArray()
            val p1363 = P256.derToP1363(signDer(private, message))
            assertEquals(64, p1363.size)
            assertTrue(verifyP1363(publicX963, message, p1363))
        }
    }

    @Test
    fun zeroLeadingCoordinatesStay32Bytes() {
        val z = v.getJSONObject("zeroLeadingKey")
        val point = Bytes.fromHex(z.getString("publicX963Hex"))
        val jwk = P256.jwk(P256.publicKey(point) as ECPublicKey)
        assertEquals(z.getJSONObject("jwk").getString("x"), jwk.x)
        assertEquals(z.getJSONObject("jwk").getString("y"), jwk.y)
        assertEquals(43, jwk.x.length)
        assertEquals(43, jwk.y.length)
        assertEquals(z.getString("thumbprint"), jwk.thumbprint)
        assertNotEquals(z.getJSONObject("wrongIfTrimmed").getString("thumbprint"), jwk.thumbprint)
        assertArrayEquals(point, P256.x963(P256.publicKey(point) as ECPublicKey))
        val s = z.getJSONObject("signature")
        assertTrue(verifyP1363(point, s.getString("message").toByteArray(), Bytes.fromB64url(s.getString("sigP1363B64url"))))
        assertArrayEquals(Bytes.fromB64url(s.getString("sigP1363B64url")), P256.derToP1363(Bytes.fromHex(s.getString("sigDerHex"))))
    }

    @Test
    fun androidAttestChallenge() {
        val a = Vectors.obj("attest.android")
        val siteKey = Vectors.obj("testEnvironment").getString("siteKey")
        assertEquals(a.getString("challengeInput"), Report.attestChallengeInput(siteKey, a.getString("ch")))
        assertEquals(a.getString("challengeHex"), Bytes.hex(Report.attestChallenge(siteKey, a.getString("ch"))))
        assertEquals(a.getString("challengeB64url"), Bytes.b64url(Report.attestChallenge(siteKey, a.getString("ch"))))
    }
}
