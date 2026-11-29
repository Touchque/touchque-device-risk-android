# Changelog

All notable changes to this project will be documented in this file. The
format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses plain semantic version tags (`1.0.0`, no `v`).

## [1.0.2] — 2026-11-29

### Fixed
- The SDK counts the reports a busy Keystore could not seal, so it can replace a key that stays stuck for a day. When `identify` finished at the moment the SDK attested its key in the background, or two `identify` calls ran at once, that count or its reset after a good signature could be lost: a stuck key could be replaced one report late, or a key that had recovered could be replaced too early. These changes can no longer overwrite each other.
- If the SDK cannot read its saved state again right after an attest completes, it now still records the attest's answer instead of dropping it.

## [1.0.1] — 2026-11-29

### Fixed
- A seal key Touchque already attested is no longer replaced when the small file that names the current key cannot be read for a moment (for example when the app has too many files open) or was left empty by a power loss. While the file cannot be read, the SDK uses the key Touchque knows (from its attest state) and does not write the file; with no such key it changes nothing and that report goes unsealed with `key_pending`. A file left empty or garbled is decided by the keys themselves (the key Touchque knows, else the older key) and written again; two keys of the same age no longer leave the seal key stuck.
- The file that names the current key is now flushed to the disk before it replaces the old one, and is never deleted. If it cannot be written, the current key stays the current one and the new key is dropped; the SDK tries again later on its usual back-off instead of making and attesting a new key on every start. Until then, reports go unsealed with `key_pending`, as before. When the folder cannot be flushed, the replaced key is kept as a spare until the next new key, so a power loss cannot leave the file naming a deleted key.
- The SDK's attest state is now written the same way (flushed, then renamed in one step), and a state file that cannot be read is no longer taken for an empty one: no attest replaces the key until it can be read again.
- A busy or failing Keystore is no longer taken for a missing key. The SDK makes, replaces or deletes a key only when it knows the key is missing or can never sign again; otherwise that report goes unsealed with `key_pending` and the key stays. A key that still cannot seal three reports in a row over at least a day is replaced all the same, so a Keystore that never says the key is gone for good (for example before Android 13) cannot leave reports unsealed for good. On Android 12, where the Keystore wraps a system error as an unrecoverable key, that error alone no longer replaces the key.
- When a new key is attested beside a known one, a Keystore error while reading the known key no longer throws the known key away if Touchque rejects the new one.
- Calling `configure` again with another site key no longer lets the previous configuration's key work run at the same time as the new one's: all key work in the app's process now waits its turn, and the replaced configuration starts no new key work (work it already started finishes first). `identify` on the new configuration no longer waits for that work when a seal key already exists. The SDK is meant for one process of your app.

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

[1.0.2]: https://github.com/Touchque/touchque-device-risk-android/releases/tag/1.0.2
[1.0.1]: https://github.com/Touchque/touchque-device-risk-android/releases/tag/1.0.1
[1.0.0]: https://github.com/Touchque/touchque-device-risk-android/releases/tag/1.0.0
