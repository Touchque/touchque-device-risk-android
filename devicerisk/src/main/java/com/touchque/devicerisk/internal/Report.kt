package com.touchque.devicerisk.internal

/** What the report says about the device's display, time zone and languages (no hardware details). */
internal data class Traits(
    /** "phone", or "tablet" when the smallest screen width is 600 dp or more. */
    val formFactor: String,
    val timeZone: String,
    /** Minutes, with the web's sign: Turkey (UTC+3) is -180. */
    val timeZoneOffset: Int,
    /** At most three BCP 47 tags. */
    val languages: List<String>,
    /** "<width>x<height>" in dp, portrait. */
    val screen: String,
    /** The display density (dp to pixels). */
    val density: Double,
)

/**
 * The v1 app report, as Touchque's server reads it:
 * a canonical JSON body, sealed by the Keystore key over
 * "touchque-device:v1\n{aud}\n{iat}\n{nonce}\n{b64url(SHA-256(body))}".
 */
internal object Report {
    /** The app flags the server accepts; anything else is never sent. */
    val APP_FLAGS = setOf(
        "debugger", "debuggable", "screen_captured", "vpn", "dev_options", "adb",
        "a11y_control", "emulator", "key_pending", "attest_unavailable",
    )

    const val MAX_BODY_CHARS = 6144

    fun aud(packageName: String) = "android-app:$packageName"

    fun body(
        purpose: String,
        packageName: String,
        iat: Long,
        nonce: String,
        sid: String,
        aid: String?,
        challenge: String?,
        version: String,
        traits: Traits,
        flags: Collection<String>,
        ms: Long,
    ): Map<String, Any?> = mapOf(
        "v" to 1,
        "pl" to "android",
        "p" to purpose,
        "aud" to aud(packageName),
        "iat" to iat,
        "nonce" to nonce,
        "sid" to sid,
        "aid" to aid,
        "ch" to challenge,
        "tv" to version,
        "t" to mapOf(
            "os" to "Android",
            "br" to "App",
            "bv" to 0,
            "pf" to traits.formFactor,
            "tz" to traits.timeZone,
            "tzo" to traits.timeZoneOffset,
            "lang" to traits.languages.take(3),
            "scr" to traits.screen,
            "dpr" to traits.density,
            "tp" to 5,
        ),
        "s" to mapOf("app" to flags.filter { it in APP_FLAGS }.distinct().sorted()),
        "ms" to ms,
    )

    fun sealMessage(aud: String, iat: Long, nonce: String, bodyText: String): String =
        "touchque-device:v1\n$aud\n$iat\n$nonce\n${Bytes.b64url(Bytes.sha256(bodyText))}"

    /** The report JSON: {v:1, body} unsealed, or {v:1, body, seal:{jwk, aud, iat, nonce, sig}}. */
    fun json(bodyText: String, seal: Map<String, Any?>?): String =
        CanonicalJson.write(mapOf("v" to 1, "body" to bodyText, "seal" to seal))

    fun seal(jwk: P256.Jwk, aud: String, iat: Long, nonce: String, sigP1363: ByteArray): Map<String, Any?> =
        mapOf("jwk" to jwk.toMap(), "aud" to aud, "iat" to iat, "nonce" to nonce, "sig" to Bytes.b64url(sigP1363))

    /** What the Keystore key's attestation challenge commits to: this workspace and this challenge. */
    fun attestChallengeInput(siteKey: String, challenge: String) = "touchque-device-key:v1\n$siteKey\n$challenge"

    fun attestChallenge(siteKey: String, challenge: String): ByteArray = Bytes.sha256(attestChallengeInput(siteKey, challenge))

    private val SID = Regex("^tq2_[0-9a-f]{32}$")
    private val AID = Regex("^[0-9a-f]{1,16}$")

    fun isSid(value: String) = SID.matches(value)

    fun newSid(): String = "tq2_" + Bytes.hex(Bytes.random(16))

    fun newNonce(): String = Bytes.b64url(Bytes.random(16))

    /** "and:" + ANDROID_ID in lowercase; null when missing, malformed or the known shared emulator value. */
    fun aidOf(androidId: String?): String? {
        val id = androidId?.trim()?.lowercase() ?: return null
        if (!AID.matches(id) || id == "9774d56d682e549c") return null
        return "and:$id"
    }
}
