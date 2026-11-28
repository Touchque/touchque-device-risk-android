package com.touchque.devicerisk.internal

import org.json.JSONObject

/** An HTTP answer other than 2xx, or a 2xx whose body is not what Touchque sends. */
internal class ApiStatusException(val status: Int, val code: String?, val retryAfterMs: Long?) :
    Exception("Touchque answered $status${code?.let { " $it" } ?: ""}")

internal data class IdentifyAnswer(val requestId: String, val visitorId: String, val confidence: Double, val attestNeeded: Boolean)

/** The answer to an attest: attested or not, with Touchque's reason. */
internal data class AttestAnswer(val attested: Boolean, val reason: String?)

/** POST /device-risk/identify: the challenge, attest and report calls. Network failures throw IOException. */
internal class Api(apiBase: String, private val siteKey: String, private val transport: Transport) {
    private val url = "$apiBase/device-risk/identify"

    fun challenge(timeoutMs: Int): String {
        val out = call(CanonicalJson.write(mapOf("siteKey" to siteKey, "challenge" to true)), timeoutMs)
        return out.optString("challenge").takeIf { it.startsWith("ch1.") } ?: throw ApiStatusException(200, "invalid_response", null)
    }

    /** Android: the Keystore key's certificate chain, base64 DER, leaf first. */
    fun attest(challenge: String, certChain: List<String>, timeoutMs: Int): AttestAnswer {
        val body = mapOf(
            "siteKey" to siteKey,
            "attest" to mapOf("pl" to "android", "ch" to challenge, "certChain" to certChain),
        )
        val out = call(CanonicalJson.write(body), timeoutMs)
        if (!out.has("attested")) throw ApiStatusException(200, "invalid_response", null)
        return AttestAnswer(out.optBoolean("attested", false), out.optString("reason").takeIf { it.isNotEmpty() })
    }

    fun identify(report: String, timeoutMs: Int): IdentifyAnswer {
        val out = call(CanonicalJson.write(mapOf("siteKey" to siteKey, "report" to report)), timeoutMs)
        val requestId = out.optString("requestId")
        val visitorId = out.optString("visitorId")
        if (requestId.isEmpty() || visitorId.isEmpty()) throw ApiStatusException(200, "invalid_response", null)
        val confidence = out.optDouble("confidence", 0.0).takeUnless { it.isNaN() } ?: 0.0
        return IdentifyAnswer(requestId, visitorId, confidence, out.optString("attest") == "needed")
    }

    private fun call(body: String, timeoutMs: Int): JSONObject {
        val res = transport.post(url, body, timeoutMs)
        val json = runCatching { JSONObject(res.body) }.getOrNull()
        if (res.status in 300..399) {
            // Redirects are never followed: a report goes only to the apiBase the app configured.
            throw ApiStatusException(res.status, "redirect", null)
        }
        if (res.status !in 200..299) {
            val code = json?.let { j -> j.optString("code").ifEmpty { j.optString("error") } }?.takeIf { it.isNotEmpty() && it.length <= 64 }
            throw ApiStatusException(res.status, code, res.retryAfterMs)
        }
        return json ?: throw ApiStatusException(res.status, "invalid_response", null)
    }
}
