# Changelog

All notable changes to this project will be documented in this file. The
format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses plain semantic version tags (`1.0.0`, no `v`).

## [1.0.0] — 2026-11-29

First release of the Touchque Device Risk SDK for Android (`com.touchque:touchque-device-risk-android:1.0.0`).

### Added
- **`TouchqueDeviceRisk`** (Kotlin, minSdk 26, compileSdk 36, Java 11 bytecode; apps compile against API 34 or later): `configure(context, siteKey, apiBase)` once, then `identify(purpose, timeoutMs)` as a suspend function, or with an `IdentifyCallback` on the main thread for Java. Returns `Identification(requestId, visitorId, confidence)`; failures throw `TouchqueDeviceRiskException` with a `Kind` (`NOT_CONFIGURED`, `INVALID_SITE_KEY`, `INSECURE_API_BASE` with `code = "insecure_base_url"`, `NETWORK`, `TLS_PIN_MISMATCH` with `code = "tls_pin_mismatch"`, `SERVER`, `RATE_LIMITED`, `TIMEOUT`, `CANCELLED`). A `timeoutMs` of 0 or less throws `IllegalArgumentException` at once in both forms of `identify`.
- **Seal key in the Android Keystore:** P-256, signing only, StrongBox when the device has one (else the TEE), attested at once with Android key attestation over a challenge that binds your workspace (`touchque-device-key:v1`). A later key is made beside the current one and replaces it only when it is attested (or when the current key never completed an attest), so a key Touchque knows is never thrown away. One retry on a network error, a 5xx or `attest_unchallenged`, with a fresh challenge and a fresh key; after that, the next start, then 1 hour doubling to 1 day. `attested:false` keeps the key; the device is tested again only after an OS update or on `attest:"needed"`, at most once a day. `Retry-After` honoured. A Keystore failure while making the attested key gives a sealed key without attestation and the `attest_unavailable` flag, and is retried on the same back-off; only three failures in a row that do not say they may pass mark the device as unable to attest, tested again after an OS update or a week. A key that can no longer sign is replaced.
- **The v1 app report:** canonical JSON (`pl:"android"`, `aud:"android-app:<package>"`, an install id `sid` kept under `noBackupFilesDir`, `aid` from `ANDROID_ID`, display, time zone and languages, and the app flags `vpn`, `dev_options`, `adb`, `debugger`, `debuggable`, `a11y_control` (Android 12+ only), `emulator`, `key_pending`, `attest_unavailable`), sealed by the Keystore key and end-to-end encrypted to Touchque's report key in a `tqe1` envelope (ECDH P-256, HKDF-SHA256, AES-256-GCM). Every report carries a one-time challenge: when the challenge call fails, `identify` fails and sends no report.
- **Threads:** `configure` returns at once and does no disk or Keystore work on the caller's thread; the warm-up and `identify`'s Keystore, file and network work run on the SDK's own background threads.
- **Transport:** `HttpURLConnection`, `text/plain`, `User-Agent: TouchqueDeviceRisk-Android/1.0.0`. TLS pinning for `touchque.com` and every subdomain to the root keys of Let's Encrypt (ISRG Root X1, X2, YE, YR) and Google Trust Services (GTS Root R1, R4), after the platform's own trust evaluation, with no fail-open. Redirects are never followed (a 3xx is `SERVER` with `code = "redirect"`); `Retry-After` is read as seconds or as an HTTP date. Release builds accept only `https` on `touchque.com` hosts; a debuggable app also accepts any `https` host (the platform's trust only), and `http` only on `localhost`, `127.0.0.1`, `::1` and `10.0.2.2`. The scheme and host of `apiBase` are kept in lowercase. The SDK calls only `POST /device-risk/identify`.
- **Manifest:** `INTERNET` and `ACCESS_NETWORK_STATE` only; no `<queries>`.
- The only dependency is `kotlinx-coroutines-android` (an `api` dependency: `identify` is a suspend function). Kotlin language and API version 1.9 with the 2.0 standard library, so any Kotlin compiler that builds `kotlinx-coroutines` 1.9 builds against the SDK.
- **Maven Central:** the AAR with sources and javadoc jars, a full POM, GPG signatures and checksums, in a Central Portal bundle (`./gradlew :devicerisk:centralBundle`).

### Changed during the pre-release review (public API)
- `TouchqueDeviceRiskException.Kind.TLS_PIN_MISMATCH` (code `tls_pin_mismatch`) is new.
- `INSECURE_API_BASE` now carries `code = "insecure_base_url"`, as in the Touchque 2FA mobile SDKs.
- `identify` with `timeoutMs` of 0 or less throws `IllegalArgumentException` in both forms (the callback form used to report `NETWORK`).
- `configure` stores the scheme and host of `apiBase` in lowercase.
- `identify` fails when the challenge call fails, instead of sending a report without a challenge.
- The AAR asks apps for compileSdk 34 (was 36).
- The POM names the developer by id and name only.

[1.0.0]: https://github.com/Touchque/touchque-device-risk-android/releases/tag/1.0.0
