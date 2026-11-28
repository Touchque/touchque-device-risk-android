package com.touchque.devicerisk.internal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

internal open class FakeProbe(
    override val sdkInt: Int = 34,
    var vpn: Boolean = false,
    var devOptions: Boolean = false,
    var adb: Boolean = false,
    var debugger: Boolean = false,
    var debuggable: Boolean = false,
    var services: List<A11yService> = emptyList(),
    var buildFacts: BuildFacts = PIXEL,
) : DeviceProbe {
    var servicesRead = 0
    override fun vpnActive() = vpn
    override fun developerOptionsOn() = devOptions
    override fun adbOn() = adb
    override fun debuggerAttached() = debugger
    override fun appDebuggable() = debuggable
    override fun enabledAccessibilityServices(): List<A11yService> {
        servicesRead++
        return services
    }
    override fun build() = buildFacts

    companion object {
        val PIXEL = BuildFacts(
            fingerprint = "google/husky/husky:15/AP4A.250205.002/12821496:user/release-keys",
            model = "Pixel 8 Pro", manufacturer = "Google", brand = "google", device = "husky", product = "husky", hardware = "husky",
        )
        val EMULATOR = BuildFacts(
            fingerprint = "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.005/12228598:userdebug/dev-keys",
            model = "sdk_gphone64_arm64", manufacturer = "Google", brand = "google", device = "emu64a", product = "sdk_gphone64_arm64", hardware = "ranchu",
        )
    }
}

class FlagsTest {
    private val controller = A11yService(isAccessibilityTool = false, canPerformGestures = true, canRetrieveWindowContent = true)

    @Test
    fun aCleanPhoneSendsNoFlags() {
        assertEquals(emptyList<String>(), Flags.compute(FakeProbe(), keyPending = false))
    }

    @Test
    fun eachFlagFromItsRead() {
        val probe = FakeProbe(vpn = true, devOptions = true, adb = true, debugger = true, debuggable = true, services = listOf(controller), buildFacts = FakeProbe.EMULATOR)
        assertEquals(
            listOf("a11y_control", "adb", "debuggable", "debugger", "dev_options", "emulator", "key_pending", "vpn"),
            Flags.compute(probe, keyPending = true),
        )
        assertEquals(listOf("vpn"), Flags.compute(FakeProbe(vpn = true), keyPending = false))
        assertEquals(listOf("key_pending"), Flags.compute(FakeProbe(), keyPending = true))
        assertEquals(listOf("attest_unavailable"), Flags.compute(FakeProbe(), keyPending = false, attestUnavailable = true))
    }

    @Test
    fun a11yControlOnlyOnApi31AndLater() {
        for (sdk in 26..30) {
            val probe = FakeProbe(sdkInt = sdk, services = listOf(controller))
            assertEquals("API $sdk", emptyList<String>(), Flags.compute(probe, keyPending = false))
            assertEquals("API $sdk never reads accessibility services", 0, probe.servicesRead)
        }
        for (sdk in 31..36) {
            assertEquals(listOf("a11y_control"), Flags.compute(FakeProbe(sdkInt = sdk, services = listOf(controller)), keyPending = false))
        }
    }

    @Test
    fun a11yControlNeedsANonToolWithGesturesAndWindowContent() {
        assertTrue(Flags.controls(controller))
        assertFalse(Flags.controls(controller.copy(isAccessibilityTool = true)))
        assertFalse(Flags.controls(controller.copy(canPerformGestures = false)))
        assertFalse(Flags.controls(controller.copy(canRetrieveWindowContent = false)))
        val screenReader = A11yService(isAccessibilityTool = true, canPerformGestures = true, canRetrieveWindowContent = true)
        assertEquals(emptyList<String>(), Flags.compute(FakeProbe(services = listOf(screenReader)), keyPending = false))
    }

    @Test
    fun aFailingReadIsLeftOut() {
        val probe = object : FakeProbe(vpn = true) {
            override fun adbOn(): Boolean = throw SecurityException("no access")
        }
        assertEquals(listOf("vpn"), Flags.compute(probe, keyPending = false))
    }

    @Test
    fun emulatorHeuristic() {
        assertTrue(Flags.isEmulator(FakeProbe.EMULATOR))
        assertFalse(Flags.isEmulator(FakeProbe.PIXEL))
        assertTrue(Flags.isEmulator(FakeProbe.PIXEL.copy(manufacturer = "Genymotion")))
        assertTrue(Flags.isEmulator(FakeProbe.PIXEL.copy(hardware = "goldfish")))
    }

    @Test
    fun onlyAllowlistedFlagsReachTheBody() {
        val traits = Traits("phone", "UTC", 0, listOf("en-US"), "412x915", 2.625)
        val body = Report.body("sign_in", "com.example.app", 1L, "n", "tq2_" + "0".repeat(32), null, null, "1.0.0", traits, listOf("vpn", "rooted", "vpn"), 1)
        assertEquals(mapOf("app" to listOf("vpn")), body["s"])
    }
}
