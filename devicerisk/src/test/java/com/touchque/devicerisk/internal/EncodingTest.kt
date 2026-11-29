package com.touchque.devicerisk.internal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class EncodingTest {
    @Test
    fun canonicalJsonMatchesJsonStringify() {
        assertEquals("{\"a\":1,\"b\":[true,false,null],\"c\":\"x\"}", CanonicalJson.write(mapOf("c" to "x", "a" to 1, "b" to listOf(true, false, null))))
        // null map entries are left out, as JSON.stringify leaves out undefined.
        assertEquals("{\"a\":1}", CanonicalJson.write(mapOf("a" to 1, "b" to null)))
        assertEquals("[3,2.625,-180,0.1,1795683631,1.33125]", CanonicalJson.write(listOf(3.0, 2.625, -180, 0.1, 1795683631L, 1.33125f)))
        assertEquals("\"a/b \\\"q\\\" \\\\ \\n\\r\\t\\b\\f \\u0001 é 😀\"", CanonicalJson.write("a/b \"q\" \\ \n\r\t\b\u000c \u0001 é 😀"))
        assertEquals("\"\\ud800\"", CanonicalJson.write("\ud800"))
    }

    @Test
    fun sidAndAid() {
        val sid = Report.newSid()
        assertTrue(sid, Report.isSid(sid))
        assertEquals("and:5f2c1e9a7b3d4c60", Report.aidOf("5F2C1E9A7B3D4C60"))
        assertEquals("and:abc", Report.aidOf("abc"))
        assertNull(Report.aidOf(null))
        assertNull(Report.aidOf("9774d56d682e549c"))
        assertNull(Report.aidOf("not-hex"))
        assertNull(Report.aidOf("0123456789abcdef0"))
    }

    @Test
    fun apiBaseRules() {
        // Release (not debuggable): https on touchque.com only.
        assertEquals("https://api.touchque.com", ApiBase.check("https://api.touchque.com/", debuggable = false))
        assertEquals("https://touchque.com", ApiBase.check("https://touchque.com", debuggable = false))
        assertNull(ApiBase.check("http://api.touchque.com", debuggable = false))
        assertNull(ApiBase.check("https://api.example.com", debuggable = false))
        assertNull(ApiBase.check("https://touchque.com.evil.com", debuggable = false))
        assertNull(ApiBase.check("https://eviltouchque.com", debuggable = false))
        assertNull(ApiBase.check("https://user@api.touchque.com", debuggable = false))
        assertNull(ApiBase.check("http://localhost:8080", debuggable = false))
        // Debug: any https host, http on localhost only.
        assertEquals("https://api.example.com/_tq", ApiBase.check("https://api.example.com/_tq/", debuggable = true))
        assertEquals("http://localhost:8080", ApiBase.check("http://localhost:8080", debuggable = true))
        assertEquals("http://10.0.2.2:8080", ApiBase.check("http://10.0.2.2:8080", debuggable = true))
        assertEquals("http://127.0.0.1:8080", ApiBase.check("http://127.0.0.1:8080", debuggable = true))
        assertEquals("http://[::1]:8080", ApiBase.check("http://[::1]:8080", debuggable = true))
        assertNull(ApiBase.check("http://192.168.1.10:8080", debuggable = true))
        assertNull(ApiBase.check("http://localhost.example.com", debuggable = true))
        assertNull(ApiBase.check("http://api.example.com", debuggable = true))
        assertNull(ApiBase.check("http://10.0.2.2:8080", debuggable = false))
        assertNull(ApiBase.check("ftp://api.touchque.com", debuggable = true))
        assertNull(ApiBase.check("not a url", debuggable = true))
        // Scheme and host are stored in lowercase (one workspace, one attest tag), the path as given.
        assertEquals("https://api.touchque.com", ApiBase.check("HTTPS://API.Touchque.COM/", debuggable = false))
        assertEquals("https://api.touchque.com", ApiBase.check("https://api.touchque.com./", debuggable = false))
        assertEquals("https://api.example.com/_TQ", ApiBase.check("https://Api.Example.com/_TQ", debuggable = true))
        assertEquals("http://localhost:8080", ApiBase.check("HTTP://LOCALHOST:8080", debuggable = true))
    }

    @Test
    fun retryAfterSeconds() {
        assertEquals(30_000L, retryAfterMs("30"))
        assertEquals(86_400_000L, retryAfterMs("999999"))
        assertNull(retryAfterMs(null))
        assertNull(retryAfterMs("-5"))
        assertNull(retryAfterMs("soon"))
        // An HTTP date: the time left, never negative, at most one day.
        val now = 1_792_567_680_000L // Wed, 21 Oct 2026 07:28:00 GMT
        assertEquals(90_000L, retryAfterMs("Wed, 21 Oct 2026 07:29:30 GMT", now))
        assertEquals(0L, retryAfterMs("Wed, 21 Oct 2026 07:27:00 GMT", now))
        assertEquals(86_400_000L, retryAfterMs("Sat, 24 Oct 2026 07:28:00 GMT", now))
    }

    @Test
    fun storesTouchNoDiskUntilFirstUse() {
        var resolved = 0
        val unavailable = lazy<File> {
            resolved++
            throw IllegalStateException("no storage")
        }
        val state = FileStateStore(unavailable)
        val sids = SidStore(unavailable)
        assertEquals(0, resolved)
        // Storage that cannot be reached: the state is an error (never an empty state that would replace a known key),
        // a save is dropped, and a valid install id for this run.
        assertTrue(runCatching { state.load() }.isFailure)
        state.save(AttestState(attestUnsupported = true))
        val sid = sids.get()
        assertTrue(Report.isSid(sid))
        assertEquals(sid, sids.get())
    }

    @Test
    fun storesKeepTheirFilesInTheFolder() {
        val dir = Files.createTempDirectory("touchque-device-risk").toFile()
        try {
            val folder = lazy { File(dir, "touchque-device-risk") }
            val sid = SidStore(folder).get()
            assertEquals(sid, SidStore(folder).get())
            FileStateStore(folder).save(AttestState(attestedFor = "t|w", backoffUntil = 5))
            assertEquals(AttestState(attestedFor = "t|w", backoffUntil = 5), FileStateStore(folder).load())
        } finally {
            dir.deleteRecursively()
        }
    }
}
