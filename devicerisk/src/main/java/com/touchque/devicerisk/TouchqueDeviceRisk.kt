package com.touchque.devicerisk

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.touchque.devicerisk.internal.AndroidEnvironment
import com.touchque.devicerisk.internal.Api
import com.touchque.devicerisk.internal.ApiBase
import com.touchque.devicerisk.internal.ApiStatusException
import com.touchque.devicerisk.internal.Engine
import com.touchque.devicerisk.internal.UrlConnectionTransport
import com.touchque.devicerisk.internal.isPinMismatch
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout

/**
 * Touchque Device Risk for Android apps.
 *
 * ```
 * // Application.onCreate
 * TouchqueDeviceRisk.configure(this, siteKey = "tqpk_…")
 *
 * // on sign-in (in a coroutine)
 * val id = TouchqueDeviceRisk.identify(Purpose.SIGN_IN)
 * // send id.requestId to your server with the sign-in; your server reads the
 * // trusted result with POST /device-risk/check (a Touchque server SDK).
 * ```
 *
 * On any error, send no requestId: your server's check then answers
 * device_identification_missing, and you can ask for a second step.
 */
object TouchqueDeviceRisk {
    /** This SDK's version, as sent in the User-Agent and the report. */
    const val VERSION: String = BuildConfig.SDK_VERSION

    private val SITE_KEY = Regex("^tqpk_[A-Za-z0-9_-]{32}$")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main by lazy { Handler(Looper.getMainLooper()) }

    @Volatile
    private var engine: Engine? = null

    /**
     * Sets your workspace's Device risk site key (dashboard → Device risk →
     * Settings) and starts preparing the seal key in the background. Call it
     * once, early (Application.onCreate), in your app's main process: the SDK
     * keeps its key and state for one process. Only the application context is
     * kept. It returns at once: it does no disk or Keystore work on the calling
     * thread. Calling it again with another site key or apiBase replaces the
     * configuration; the previous one starts no new key work, and key work it
     * already started (an attest under way) finishes first.
     *
     * @param apiBase Touchque's API. Release builds accept only https on
     *   touchque.com or a subdomain of it; a debuggable app also accepts any
     *   https host, and http on localhost, 127.0.0.1, ::1 and 10.0.2.2 (the
     *   emulator's address for your computer). The scheme and host are
     *   lowercased. Connections to touchque.com hosts are TLS pinned.
     * @throws TouchqueDeviceRiskException INVALID_SITE_KEY, or INSECURE_API_BASE
     *   (code insecure_base_url). The previous configuration then stays.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(TouchqueDeviceRiskException::class)
    fun configure(context: Context, siteKey: String, apiBase: String = "https://api.touchque.com") {
        if (!SITE_KEY.matches(siteKey)) throw TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.INVALID_SITE_KEY)
        val app = context.applicationContext ?: context
        val env = AndroidEnvironment(app)
        val base = ApiBase.check(apiBase, env.debuggable)
            ?: throw TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.INSECURE_API_BASE, code = "insecure_base_url")
        synchronized(this) {
            val current = engine
            if (current != null && current.siteKey == siteKey && current.apiBase == base) return
            val next = Engine(
                siteKey = siteKey,
                apiBase = base,
                api = Api(base, siteKey, UrlConnectionTransport("TouchqueDeviceRisk-Android/$VERSION")),
                keys = env.sealKeys,
                state = env.stateStore,
                env = env,
                scope = scope,
            )
            // The replaced engine starts no more key work; work it already started finishes first (one lock).
            current?.retire()
            engine = next
            next.start()
        }
    }

    /**
     * Identifies this install and device for one action. Send the requestId to
     * your server with the action; your server reads the trusted result. The
     * Keystore, file and network work runs on the SDK's own background threads,
     * so any dispatcher (the main one included) may call it.
     *
     * @param timeoutMs the whole call, including the network; more than 0.
     * @throws TouchqueDeviceRiskException on any failure (send no requestId then).
     * @throws IllegalArgumentException when timeoutMs is 0 or less (a programming error).
     */
    @Throws(TouchqueDeviceRiskException::class)
    suspend fun identify(purpose: Purpose = Purpose.SIGN_IN, timeoutMs: Long = 5000): Identification {
        require(timeoutMs > 0) { "timeoutMs must be more than 0" }
        val current = engine ?: throw TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.NOT_CONFIGURED)
        try {
            val out = withTimeout(timeoutMs) { current.identify(purpose.wire, timeoutMs) }
            return Identification(out.requestId, out.visitorId, out.confidence)
        } catch (e: TimeoutCancellationException) {
            throw TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.TIMEOUT).withCause(e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: TouchqueDeviceRiskException) {
            throw e
        } catch (e: ApiStatusException) {
            throw if (e.status == 429) {
                TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.RATE_LIMITED, status = 429, code = e.code, retryAfterMs = e.retryAfterMs)
            } else {
                TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.SERVER, status = e.status, code = e.code)
            }
        } catch (e: Exception) {
            throw if (isPinMismatch(e)) {
                TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.TLS_PIN_MISMATCH, code = "tls_pin_mismatch").withCause(e)
            } else {
                TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.NETWORK).withCause(e)
            }
        }
    }

    /**
     * The same, for Java and callback code: [callback] runs on the main thread
     * with the identification, or with the error.
     *
     * @throws IllegalArgumentException at once, when timeoutMs is 0 or less (a programming error).
     */
    @JvmStatic
    @JvmOverloads
    fun identify(purpose: Purpose = Purpose.SIGN_IN, timeoutMs: Long = 5000, callback: IdentifyCallback) {
        require(timeoutMs > 0) { "timeoutMs must be more than 0" }
        scope.launch {
            val result = try {
                Result.success(identify(purpose, timeoutMs))
            } catch (e: TouchqueDeviceRiskException) {
                Result.failure(e)
            } catch (e: CancellationException) {
                Result.failure(TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.CANCELLED).withCause(e))
            } catch (e: Exception) {
                Result.failure(TouchqueDeviceRiskException(TouchqueDeviceRiskException.Kind.NETWORK).withCause(e))
            }
            main.post {
                callback.onResult(result.getOrNull(), result.exceptionOrNull() as TouchqueDeviceRiskException?)
            }
        }
    }

    private fun TouchqueDeviceRiskException.withCause(cause: Throwable) = apply { runCatching { initCause(cause) } }
}

/** What the identification is for; your server's check can require the same purpose. */
enum class Purpose(val wire: String) {
    SIGN_IN("sign_in"),
    SIGN_UP("sign_up"),
    PASSWORD_RESET("password_reset"),
    APPROVAL("approval"),
}

/**
 * One identification. Send [requestId] to your server; [visitorId] names this
 * install (and, when attested, this device across reinstalls of your app);
 * [confidence] is 0 to 1.
 */
data class Identification(val requestId: String, val visitorId: String, val confidence: Double)

/** The callback form of identify. Runs on the main thread. */
fun interface IdentifyCallback {
    /** Exactly one of [result] and [error] is not null. */
    fun onResult(result: Identification?, error: TouchqueDeviceRiskException?)
}

/**
 * Why identify (or configure) failed. On any of these, send no requestId.
 *
 * @property status the HTTP status for SERVER and RATE_LIMITED.
 * @property code Touchque's error code when it sent one (for example
 *   app_not_listed); insecure_base_url for INSECURE_API_BASE and
 *   tls_pin_mismatch for TLS_PIN_MISMATCH.
 * @property retryAfterMs for RATE_LIMITED, when to try again.
 */
class TouchqueDeviceRiskException(
    val kind: Kind,
    val status: Int? = null,
    val code: String? = null,
    val retryAfterMs: Long? = null,
) : Exception() {
    enum class Kind { NOT_CONFIGURED, INVALID_SITE_KEY, INSECURE_API_BASE, NETWORK, TLS_PIN_MISMATCH, SERVER, RATE_LIMITED, TIMEOUT, CANCELLED }

    override val message: String
        get() = when (kind) {
            Kind.NOT_CONFIGURED -> "Call TouchqueDeviceRisk.configure first."
            Kind.INVALID_SITE_KEY -> "The site key must be your workspace's Device risk site key (tqpk_…)."
            Kind.INSECURE_API_BASE -> "apiBase must be https on touchque.com (debug builds: any https host, or http on localhost)."
            Kind.NETWORK -> "Touchque could not be reached."
            Kind.TLS_PIN_MISMATCH -> "The connection to Touchque was refused: its certificate is not from a certificate authority Touchque uses. Another network may be intercepting the connection."
            Kind.SERVER -> "Touchque answered ${status ?: "?"}${code?.let { " ($it)" } ?: ""}."
            Kind.RATE_LIMITED -> "Too many requests; try again later."
            Kind.TIMEOUT -> "Touchque did not answer in time."
            Kind.CANCELLED -> "The identification was cancelled."
        }
}
