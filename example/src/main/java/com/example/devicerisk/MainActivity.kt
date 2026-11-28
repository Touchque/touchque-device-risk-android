package com.example.devicerisk

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.touchque.devicerisk.Purpose
import com.touchque.devicerisk.TouchqueDeviceRisk
import com.touchque.devicerisk.TouchqueDeviceRiskException

/**
 * Configure once, identify on each sign-in, and send the requestId to your
 * server with the sign-in. On an error, send no requestId.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val siteKey = intent.getStringExtra("siteKey") ?: BuildConfig.SITE_KEY
        val apiBase = intent.getStringExtra("apiBase") ?: BuildConfig.API_BASE

        val output = TextView(this).apply { setPadding(0, 32, 0, 0) }
        val button = Button(this).apply { text = getString(android.R.string.ok) }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(48, 96, 48, 48)
            addView(TextView(this@MainActivity).apply { text = "Touchque Device Risk ${TouchqueDeviceRisk.VERSION}" })
            addView(button)
            addView(output)
        })

        try {
            // Usually in Application.onCreate.
            TouchqueDeviceRisk.configure(this, siteKey, apiBase)
        } catch (e: TouchqueDeviceRiskException) {
            output.text = e.message
            button.isEnabled = false
            return
        }

        button.setOnClickListener {
            output.text = "…"
            TouchqueDeviceRisk.identify(Purpose.SIGN_IN) { result, error ->
                output.text = if (result != null) {
                    "requestId ${result.requestId}\nvisitorId ${result.visitorId}\nconfidence ${result.confidence}"
                } else {
                    "${error?.kind} ${error?.code ?: ""}\n${error?.message}"
                }
            }
        }
    }
}
