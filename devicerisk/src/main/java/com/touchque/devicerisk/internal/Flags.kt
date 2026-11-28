package com.touchque.devicerisk.internal

/** An enabled accessibility service, reduced to the three facts a11y_control needs. */
internal data class A11yService(val isAccessibilityTool: Boolean, val canPerformGestures: Boolean, val canRetrieveWindowContent: Boolean)

/** Build fields for the local emulator heuristic. */
internal data class BuildFacts(
    val fingerprint: String,
    val model: String,
    val manufacturer: String,
    val brand: String,
    val device: String,
    val product: String,
    val hardware: String,
)

/** What the flags read from the device; the Android implementation is AndroidProbe, the tests use fakes. */
internal interface DeviceProbe {
    val sdkInt: Int
    fun vpnActive(): Boolean
    fun developerOptionsOn(): Boolean
    fun adbOn(): Boolean
    fun debuggerAttached(): Boolean
    fun appDebuggable(): Boolean
    /** Read only on API 31+ (isAccessibilityTool exists from 31). */
    fun enabledAccessibilityServices(): List<A11yService>
    fun build(): BuildFacts
}

/**
 * The app flags (s.app): booleans the SDK computes on the device. Only the
 * names of the flags that are true are sent; nothing else about the device.
 * A flag whose read fails is left out.
 */
internal object Flags {
    const val A11Y_MIN_SDK = 31

    /**
     * @param keyPending the report goes unsealed (no seal key yet, or it could not sign).
     * @param attestUnavailable the Keystore could not make an attested key, and the seal key is not attested.
     */
    fun compute(probe: DeviceProbe, keyPending: Boolean, attestUnavailable: Boolean = false): List<String> {
        val out = mutableListOf<String>()
        fun check(name: String, read: () -> Boolean) {
            if (runCatching(read).getOrDefault(false)) out += name
        }
        check("vpn") { probe.vpnActive() }
        check("dev_options") { probe.developerOptionsOn() }
        check("adb") { probe.adbOn() }
        check("debugger") { probe.debuggerAttached() }
        check("debuggable") { probe.appDebuggable() }
        // Never on API 26-30: before 31 a service cannot say it is an assistive tool.
        if (probe.sdkInt >= A11Y_MIN_SDK) check("a11y_control") { probe.enabledAccessibilityServices().any(::controls) }
        check("emulator") { isEmulator(probe.build()) }
        if (keyPending) out += "key_pending"
        if (attestUnavailable) out += "attest_unavailable"
        return out.sorted()
    }

    /** A service that is not an assistive tool and can both read the screen and perform gestures. */
    fun controls(s: A11yService) = !s.isAccessibilityTool && s.canPerformGestures && s.canRetrieveWindowContent

    /** A local heuristic over Build fields (Android Studio emulators, Genymotion, generic images). */
    fun isEmulator(b: BuildFacts): Boolean {
        val fp = b.fingerprint.lowercase()
        val model = b.model.lowercase()
        val product = b.product.lowercase()
        val hardware = b.hardware.lowercase()
        return fp.startsWith("generic") || fp.startsWith("unknown") || fp.contains("emulator") || fp.contains("sdk_gphone") ||
            model.contains("google_sdk") || model.contains("emulator") || model.contains("android sdk built for") || model.startsWith("sdk_gphone") ||
            b.manufacturer.contains("Genymotion", ignoreCase = true) ||
            (b.brand.startsWith("generic") && b.device.startsWith("generic")) ||
            product == "sdk" || product == "google_sdk" || product.startsWith("sdk_") || product.contains("emulator") || product.contains("simulator") ||
            hardware == "goldfish" || hardware == "ranchu" || hardware == "vbox86"
    }
}
