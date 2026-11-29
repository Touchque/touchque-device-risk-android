package com.touchque.devicerisk.internal

import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.ApplicationInfo
import android.hardware.display.DisplayManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Debug
import android.os.LocaleList
import android.provider.Settings
import android.view.Display
import android.view.accessibility.AccessibilityManager
import androidx.annotation.RequiresApi
import java.io.File
import java.util.TimeZone
import kotlin.math.roundToInt

/** What the engine needs from the app and the device; the tests use fakes. */
internal interface Environment {
    val packageName: String
    /** The app is debuggable (a debug build): any https API base, and http on localhost, are allowed. */
    val debuggable: Boolean
    /** The OS build (fingerprint and security patch): a new one tests an unattested key again. */
    val buildId: String
    fun sid(): String
    fun androidId(): String?
    fun traits(): Traits
    fun probe(): DeviceProbe
    fun nowMs(): Long
}

/**
 * The application context only; nothing here holds an Activity. Making one
 * touches no disk: noBackupFilesDir (which creates the folder) is first read
 * by the SDK's own background work, never on the thread that calls configure.
 */
internal class AndroidEnvironment(private val context: Context) : Environment {
    private val dir = lazy { File(context.noBackupFilesDir, "touchque-device-risk") }
    private val sids = SidStore(dir)
    private val probe = AndroidProbe(context)

    val stateStore: StateStore = FileStateStore(dir)
    val sealKeys: KeyBackend = KeystoreSealKey(dir, known = { stateStore.load().knownKeys() })

    override val packageName: String = context.packageName
    override val debuggable: Boolean = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    override val buildId: String get() = "${Build.FINGERPRINT.orEmpty()}|${Build.VERSION.SECURITY_PATCH.orEmpty()}"

    override fun sid() = sids.get()

    // ANDROID_ID is per app signing key, user and device on Android 8+; Touchque keeps only a keyed per-workspace hash.
    @SuppressLint("HardwareIds")
    override fun androidId(): String? = runCatching { Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) }.getOrNull()

    override fun traits(): Traits {
        val resources = context.resources
        val metrics = resources.displayMetrics
        val density = metrics.density.takeIf { it > 0f } ?: 1f
        val (wPx, hPx) = runCatching {
            val mode = context.getSystemService(DisplayManager::class.java)!!.getDisplay(Display.DEFAULT_DISPLAY)!!.mode
            mode.physicalWidth to mode.physicalHeight
        }.getOrElse { metrics.widthPixels to metrics.heightPixels }
        val w = (wPx / density).roundToInt()
        val h = (hPx / density).roundToInt()
        val tz = TimeZone.getDefault()
        val locales = LocaleList.getDefault()
        val languages = (0 until minOf(locales.size(), 3)).map { locales[it].toLanguageTag() }
        return Traits(
            formFactor = if (resources.configuration.smallestScreenWidthDp >= 600) "tablet" else "phone",
            timeZone = tz.id,
            timeZoneOffset = -(tz.getOffset(System.currentTimeMillis()) / 60_000),
            languages = languages,
            screen = "${minOf(w, h)}x${maxOf(w, h)}",
            // 2.625f, not 2.625000047683716.
            density = density.toString().toDouble(),
        )
    }

    override fun probe(): DeviceProbe = probe

    override fun nowMs() = System.currentTimeMillis()
}

internal class AndroidProbe(private val context: Context) : DeviceProbe {
    override val sdkInt: Int get() = Build.VERSION.SDK_INT

    override fun vpnActive(): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val network = cm.activeNetwork ?: return false
        return cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    override fun developerOptionsOn() =
        Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1

    override fun adbOn() = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1

    override fun debuggerAttached() = Debug.isDebuggerConnected() || Debug.waitingForDebugger()

    override fun appDebuggable() = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    override fun enabledAccessibilityServices(): List<A11yService> =
        if (Build.VERSION.SDK_INT >= Flags.A11Y_MIN_SDK) AccessibilityServices.read(context) else emptyList()

    override fun build() = BuildFacts(
        fingerprint = Build.FINGERPRINT.orEmpty(),
        model = Build.MODEL.orEmpty(),
        manufacturer = Build.MANUFACTURER.orEmpty(),
        brand = Build.BRAND.orEmpty(),
        device = Build.DEVICE.orEmpty(),
        product = Build.PRODUCT.orEmpty(),
        hardware = Build.HARDWARE.orEmpty(),
    )
}

/** isAccessibilityTool exists from Android 12 (API 31). Only the three booleans are kept. */
@RequiresApi(Build.VERSION_CODES.S)
internal object AccessibilityServices {
    fun read(context: Context): List<A11yService> {
        val am = context.getSystemService(AccessibilityManager::class.java) ?: return emptyList()
        return am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).map {
            A11yService(
                isAccessibilityTool = it.isAccessibilityTool,
                canPerformGestures = (it.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0,
                canRetrieveWindowContent = (it.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0,
            )
        }
    }
}
