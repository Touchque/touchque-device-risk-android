package com.touchque.devicerisk.internal

import android.annotation.SuppressLint
import android.net.http.X509TrustManagerExtensions
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * TLS pinning, the same set as the Touchque 2FA mobile SDKs: a connection to
 * touchque.com, or to any subdomain at any depth, must chain to one of these
 * root keys (SHA-256 of the SubjectPublicKeyInfo, base64): the Let's Encrypt
 * (ISRG) roots and the Google Trust Services roots. Touchque only moves its
 * certificates between these two certificate authorities. A pin is a key, so
 * the self-signed and the cross-signed certificates of a root match the same
 * pin. Any other host (only a debuggable app may use one, for example a test
 * server on localhost or 10.0.2.2) uses the system's trust only.
 */
internal object TlsPins {
    val pins: Map<String, String> = linkedMapOf(
        "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=" to "ISRG Root X1",
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=" to "ISRG Root X2",
        "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=" to "ISRG Root YE",
        "fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=" to "ISRG Root YR",
        "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=" to "GTS Root R1",
        "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=" to "GTS Root R4",
    )

    /** touchque.com and every subdomain at any depth (compared in lowercase, without a final dot). */
    fun isPinned(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT).trimEnd('.')
        return h == "touchque.com" || h.endsWith(".touchque.com")
    }

    fun spkiSha256(certificate: X509Certificate): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded))

    /** Whether any certificate of the chain the platform validated carries a pinned key. */
    fun matches(validatedChain: List<X509Certificate>): Boolean = validatedChain.any { spkiSha256(it) in pins }
}

/** The chain the platform built and trusts for [host], or a CertificateException when it does not trust it. */
internal fun interface ChainValidator {
    fun validate(chain: Array<X509Certificate>, authType: String, host: String): List<X509Certificate>
}

/** The server's chain has none of the pinned keys (the platform itself trusted it). */
internal class PinMismatchCertificateException(host: String) :
    CertificateException("The certificate chain of $host has none of Touchque's pinned root keys")

/**
 * Trust for one pinned host: the platform's trust evaluation first (its trust
 * store, the app's network security config, and its rules), then at least one
 * pinned key in the chain the platform validated, not in the chain the
 * server sent. Any failure refuses the connection: there is no fail-open.
 * (Lint warns about any custom trust manager; this one only adds a check on
 * top of Android's own.)
 */
@SuppressLint("CustomX509TrustManager")
internal class PinningTrustManager(
    private val host: String,
    private val platform: X509TrustManager,
    private val validator: ChainValidator,
) : X509TrustManager {
    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty() || authType.isNullOrEmpty()) throw CertificateException("no server certificate")
        val validated = validator.validate(chain, authType, host)
        if (!TlsPins.matches(validated)) throw PinMismatchCertificateException(host)
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?): Unit =
        throw CertificateException("client certificates are not checked here")

    override fun getAcceptedIssuers(): Array<X509Certificate> = platform.acceptedIssuers
}

/** The connection was refused because Touchque's certificate chain has none of the pinned keys. */
internal class TlsPinMismatchException(cause: Throwable) : IOException("TLS pin mismatch", cause)

/** Whether [e] (or a cause of it) is a pin mismatch. */
internal fun isPinMismatch(e: Throwable): Boolean =
    generateSequence(e) { it.cause }.take(10).any { it is PinMismatchCertificateException || it is TlsPinMismatchException }

/** The platform's default trust manager (on Android: the trust store and the app's network security config). */
internal fun platformTrustManager(): X509TrustManager {
    val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    factory.init(null as KeyStore?)
    return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
}

/** Android: X509TrustManagerExtensions validates for the host name and returns the chain it built. */
internal fun androidChainValidator(platform: X509TrustManager): ChainValidator {
    val extensions = X509TrustManagerExtensions(platform)
    return ChainValidator { chain, authType, host -> extensions.checkServerTrusted(chain, authType, host) }
}

/** A socket factory whose connections to [host] are pinned. */
internal fun pinnedSocketFactory(host: String, platform: X509TrustManager, validator: ChainValidator): SSLSocketFactory =
    SSLContext.getInstance("TLS").apply {
        init(null, arrayOf(PinningTrustManager(host, platform, validator)), null)
    }.socketFactory
