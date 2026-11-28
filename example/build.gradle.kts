// A sample app: identifies on a button press and shows the requestId.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "com.example.devicerisk"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.devicerisk"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
        // Your workspace's Device risk site key and Touchque's API. Override per launch with
        // adb shell am start -n com.example.devicerisk/.MainActivity -e siteKey tqpk_…
        // A debug build also takes -e apiBase: any https host, or http on the emulator's
        // 10.0.2.2 (your computer's localhost) for a test server of your own.
        buildConfigField("String", "SITE_KEY", "\"tqpk_00000000000000000000000000000000\"")
        buildConfigField("String", "API_BASE", "\"https://api.touchque.com\"")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    implementation(project(":devicerisk"))
    implementation(libs.kotlinx.coroutines.android)
}
