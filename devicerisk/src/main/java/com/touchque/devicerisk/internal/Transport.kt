package com.touchque.devicerisk.internal

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/** Which API base the SDK may talk to. */
internal object ApiBase {
    private val LOOPBACK = setOf("localhost", "127.0.0.1", "[::1]", "::1", "10.0.2.2")

    /**
     * The normalised base, or null when not allowed: scheme and host in
     * lowercase (without a final dot), no trailing slash. An app that is not
     * debuggable (a release build) may use only https on touchque.com or a
     * subdomain of it; a debuggable app may use any https host, and http on
     * localhost (10.0.2.2 is the emulator's address for the computer's
     * localhost). This is stricter than the Touchque 2FA SDKs on purpose:
     * Touchque refuses app reports sent through a proxy, so a release build
     * has no other host to talk to.
     */
    fun check(apiBase: String, debuggable: Boolean): String? {
        val uri = runCatching { URI(apiBase.trim()) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
        val host = uri.host?.lowercase(Locale.ROOT)?.trimEnd('.')?.takeIf { it.isNotEmpty() } ?: return null
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        val ok = when {
            scheme == "https" && (host == "touchque.com" || host.endsWith(".touchque.com")) -> true
            !debuggable -> false
            scheme == "https" -> true
            scheme == "http" -> host in LOOPBACK
            else -> false
        }
        if (!ok) return null
        val port = if (uri.port != -1) ":${uri.port}" else ""
        return "$scheme://$host$port${uri.rawPath.orEmpty()}".trimEnd('/')
    }
}

internal class HttpResponse(val status: Int, val body: String, val retryAfterMs: Long?)

/** One POST of a text/plain JSON body. Throws IOException when Touchque cannot be reached. */
internal fun interface Transport {
    fun post(url: String, body: String, timeoutMs: Int): HttpResponse
}

/**
 * HttpURLConnection (HTTPS in release builds): no redirects and no caches.
 * Connections to touchque.com and its subdomains are pinned (TlsPins): the
 * platform's trust evaluation first, then a pinned root key in the validated
 * chain. Other hosts (debuggable apps only) use the platform's trust only.
 */
internal class UrlConnectionTransport(
    private val userAgent: String,
    private val socketFactoryFor: (host: String) -> SSLSocketFactory? = PinnedFactories()::forHost,
) : Transport {
    override fun post(url: String, body: String, timeoutMs: Int): HttpResponse {
        val connection = URL(url).openConnection() as HttpURLConnection
        try {
            if (connection is HttpsURLConnection) {
                socketFactoryFor(connection.url.host)?.let { connection.sslSocketFactory = it }
            } else if (TlsPins.isPinned(connection.url.host)) {
                // ApiBase never allows it; refuse rather than send a pinned host's traffic in the clear.
                throw IOException("plain http to a pinned host")
            }
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.doOutput = true
            connection.connectTimeout = timeoutMs.coerceAtLeast(1)
            connection.readTimeout = timeoutMs.coerceAtLeast(1)
            connection.setRequestProperty("Content-Type", "text/plain")
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("User-Agent", userAgent)
            val bytes = body.toByteArray(Charsets.UTF_8)
            connection.setFixedLengthStreamingMode(bytes.size)
            connection.outputStream.use { it.write(bytes) }
            val status = connection.responseCode
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            val text = stream?.use { readCapped(it) } ?: ""
            return HttpResponse(status, text, retryAfterMs(connection.getHeaderField("Retry-After")))
        } catch (e: IOException) {
            throw if (isPinMismatch(e)) TlsPinMismatchException(e) else e
        } finally {
            connection.disconnect()
        }
    }

    private fun readCapped(input: InputStream): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            out.write(buffer, 0, n)
            if (out.size() > MAX_RESPONSE) throw IOException("response too large")
        }
        return out.toString("UTF-8")
    }

    private companion object {
        const val MAX_RESPONSE = 64 * 1024
    }
}

/**
 * Retry-After as milliseconds from [nowMs]: delay-seconds (what Touchque
 * sends) or an HTTP date, at most one day.
 */
internal fun retryAfterMs(header: String?, nowMs: Long = System.currentTimeMillis()): Long? {
    val value = header?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    val seconds = value.toLongOrNull()
    if (seconds != null) return if (seconds < 0) null else minOf(seconds, MAX_RETRY_AFTER_S) * 1000
    val at = runCatching { ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli() }.getOrNull()
        ?: return null
    return (at - nowMs).coerceIn(0L, MAX_RETRY_AFTER_S * 1000)
}

private const val MAX_RETRY_AFTER_S = 86_400L

/** One pinned socket factory per host, made on first use (on the SDK's background threads). */
internal class PinnedFactories(
    private val make: (String) -> SSLSocketFactory = { host ->
        val platform = platformTrustManager()
        pinnedSocketFactory(host, platform, androidChainValidator(platform))
    },
) {
    private val factories = HashMap<String, SSLSocketFactory>()

    /** The pinned factory for a touchque.com host; null for any other host (the platform's trust only). */
    @Synchronized
    fun forHost(host: String): SSLSocketFactory? {
        if (!TlsPins.isPinned(host)) return null
        val key = host.lowercase(Locale.ROOT).trimEnd('.')
        return factories.getOrPut(key) { make(key) }
    }
}
