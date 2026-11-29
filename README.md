# Touchque Device Risk SDK for Android

Touchque Device Risk for your own Android app: on sign-in, sign-up, password
reset or an approval, the SDK sends Touchque a sealed, end-to-end encrypted
report and gets back a `requestId`. Your server sends that `requestId` to
Touchque (`POST /device-risk/check`, with a Touchque server SDK) and reads the
trusted result: the visitor, how sure Touchque is, and the risk signals.

- Recognises an install of your app, and (with Android key attestation) the
  device across reinstalls of your app.
- Gives evidence from Android key attestation that your listed app made the
  report on real hardware, and the device's boot state.
- Kotlin, minSdk 26, compileSdk 36, Java 11 bytecode. The only dependency is
  `kotlinx-coroutines-android`.

## Install

```kotlin
// settings.gradle.kts: mavenCentral() in dependencyResolutionManagement.repositories
dependencies {
    implementation("com.touchque:touchque-device-risk-android:1.0.2")
}
```

Your app must compile against API 34 or later (`compileSdk = 34`); it can run
on Android 8.0 (API 26) and later.

## Before you start: list your app

In the dashboard, **Device risk → Settings → Apps**, add your Android app: its
package name and the SHA-256 of its signing certificates (the Play app signing
key and your upload key, 1 to 5 values). Without a listed Android app, Touchque
refuses app reports with `403 app_not_listed` (`TouchqueDeviceRiskException`
of kind `SERVER`, `code = "app_not_listed"`).

## Use

```kotlin
class App : Application() {
    override fun onCreate() {
        super.onCreate()
        // Your workspace's Device risk site key (dashboard → Device risk → Settings).
        TouchqueDeviceRisk.configure(this, siteKey = "tqpk_…")
    }
}

// On sign-in, in a coroutine:
val requestId = try {
    TouchqueDeviceRisk.identify(Purpose.SIGN_IN).requestId
} catch (e: TouchqueDeviceRiskException) {
    null // send no requestId
}
api.signIn(email, password, deviceRequestId = requestId)
```

Java and callback code:

```java
TouchqueDeviceRisk.identify(Purpose.SIGN_IN, 5000L, (result, error) -> {
    // Runs on the main thread. Exactly one of result and error is not null.
    String requestId = result != null ? result.getRequestId() : null;
});
```

Your server then checks the `requestId` with Touchque (see the Touchque Device
Risk server SDKs: Node, Python, Go, PHP, Ruby, Java, .NET).

**On any error, send no `requestId`.** Your server's check then answers
`device_identification_missing`, and you can ask for a second step. Never
build or reuse a `requestId` yourself.

`configure` keeps only the application context and returns at once: it does
no disk or Keystore work on your thread. Call it early: it prepares the seal
key in the background (challenge, Keystore key, attestation), so the first
`identify` is sealed. `identify` also does its Keystore, file and network work
on the SDK's own background threads, so calling it from the main thread is
safe. `identify` waits for the key for at most half its
timeout; after that the report goes unsealed with the `key_pending` flag. A
key that exists but can no longer sign (for example after a Keystore reset) is
replaced with a new one, within the call when there is time (else that one
report goes unsealed with `key_pending`), and the new key is then attested in
the background. A Keystore that is only busy never makes the SDK replace a
key at once: that report goes unsealed with `key_pending`, and the same key
seals the next one. Only a key that still cannot seal three reports in a row
over at least a day is replaced in the same way.

Use the SDK in one process of your app (usually the main one): it keeps its
key and state for one process. Calling `configure` again with another site key
replaces the configuration: the previous one starts no new key work, and key
work it already started (an attest under way) finishes first. A seal key that
already exists seals the new configuration's reports at once all the same.

Each `identify` first fetches a one-time challenge from Touchque. Without it
there is no report: `identify` fails (`NETWORK`, `TLS_PIN_MISMATCH`, `SERVER`
or `RATE_LIMITED`) and you send no `requestId`.

### Errors

| Kind | When |
|---|---|
| `NOT_CONFIGURED` | `identify` before `configure`. |
| `INVALID_SITE_KEY` | The site key is not a Device risk site key (`tqpk_` + 32 characters). |
| `INSECURE_API_BASE` | `code = "insecure_base_url"`. See "API base" below. |
| `NETWORK` | Touchque could not be reached. |
| `TLS_PIN_MISMATCH` | `code = "tls_pin_mismatch"`. The certificate of `touchque.com` (or a subdomain) did not chain to a pinned root key: something is intercepting the connection. See "Security". |
| `SERVER` | Touchque refused the call: `status`, and `code` such as `app_not_listed`, `unknown_site_key` or `device_risk_off` (`redirect` for a 3xx: redirects are never followed). `report_stale` means the phone's clock is more than 2 minutes ahead of Touchque's or 15 minutes behind it. |
| `RATE_LIMITED` | 429; `retryAfterMs` says when to try again. |
| `TIMEOUT` | No answer within `timeoutMs` (default 5000). |
| `CANCELLED` | The callback form's work was cancelled. The suspend form rethrows `CancellationException`. |

`timeoutMs` must be more than 0: both forms of `identify` throw
`IllegalArgumentException` at once otherwise (a programming error, not a
`TouchqueDeviceRiskException`).

### API base

`apiBase` defaults to `https://api.touchque.com`. A release build (an app that
is not debuggable) accepts only `https` on `touchque.com` or a subdomain of it.
A debuggable app also accepts any `https` host, and `http` on localhost
(`localhost`, `127.0.0.1`, `::1`, and `10.0.2.2`, the emulator's address for
your computer). Anything else makes `configure` throw `INSECURE_API_BASE`
(`code = "insecure_base_url"`), and the previous configuration stays. The
scheme and host are compared without case and kept in lowercase.

This is stricter than the Touchque 2FA mobile SDKs, which accept any `https`
host in a release build. It is on purpose: Touchque refuses app reports sent
through a brand proxy (`app_not_proxied`), so a release build has no other
host to talk to.

## What the SDK collects, and why

| Data | Why |
|---|---|
| An install id (`sid`, random, kept in the app's no-backup storage) | Recognises this install. |
| `ANDROID_ID` (sent as `aid`; Touchque keeps only a keyed hash per workspace) | Recognises the device across reinstalls of your app, only when the report's key is attested. `ANDROID_ID` differs per app signing key, user and device. |
| The seal key's public key and its Android key attestation certificate chain | Proves the report came from your app on real hardware, and gives the boot state (verified boot, bootloader locked, patch level). |
| Your package name, the SDK version, the purpose (sign-in, sign-up, password reset or approval) and the time | Which app and action the report is for. |
| Phone or tablet, screen size in dp, display density, time zone and offset, up to three languages | Coarse context for the visitor; never used alone to join visitors. |
| Yes/no flags: VPN active, developer options on, USB debugging on, a debugger attached, the app is debuggable, an emulator build, a non-assistive accessibility service that can control the screen (Android 12+), the seal key is not ready (`key_pending`), the Keystore could not attest the key (`attest_unavailable`) | Risk signals for your checks. Only the names of the flags that are true are sent. |
| The IP address of the request | Network signals (VPN, hosting, shared networks), and a coarse location (country) that Touchque derives from it, as for web reports. |

Not collected: no core count, memory, GPU, model id, installed apps, account
names, phone numbers, contacts or advertising id. The SDK reads no location
from the phone (no location permission, no location services); the only
location is the coarse one Touchque derives from the IP address. **No
assistive-technology state is collected**: the accessibility check is one
yes/no flag about a service that is *not* an assistive tool, computed only on
Android 12 and later, where a service can declare itself one.

The SDK needs `INTERNET` and `ACCESS_NETWORK_STATE` (to tell whether the active
network is a VPN) and declares no `<queries>`.

### How long it lasts, and how to clear it

- **On the phone:** the install id, the SDK's attestation state and the seal
  key live in your app's own storage (`noBackupFilesDir` and the Android
  Keystore). Uninstalling your app, or clearing its storage in Settings,
  deletes them; the next launch is a new install. They are not in backups.
  `ANDROID_ID` belongs to Android: it stays the same for your app's signing
  key, user and device until a factory reset.
- **At Touchque:** identifications are kept for your workspace's retention
  (30 to 90 days, set in the dashboard under Device risk → Settings). To
  delete a person's data before that, for example when they close their
  account, delete their visitor or account with the Device risk API
  (`DELETE /device-risk/visitors/{visitorId}` or
  `DELETE /device-risk/accounts/{externalUsername}`, with your server's API
  key) or in the dashboard.

## Google Play Data safety (template)

Declare, for this SDK (Touchque processes the data for you, as your service
provider, so it is collected, not shared):

- **Device or other IDs**: collected, not shared, not processed ephemerally,
  required; purpose **Fraud prevention, security, and compliance**.
- **Location → Approximate location**: collected, not shared, not processed
  ephemerally, required; purpose **Fraud prevention, security, and
  compliance**. Touchque derives a coarse location (country) from the IP
  address; the SDK reads no location from the phone.
- **App activity → App interactions**: collected, not shared, not processed
  ephemerally, required; purpose **Fraud prevention, security, and
  compliance**. Each report names the action it is for (sign-in, sign-up,
  password reset or approval) and its time.
- **App info and performance → Diagnostics**: collected, not shared, not
  processed ephemerally, required; purpose **Fraud prevention, security, and
  compliance** (the device flags above).
- **Data is encrypted in transit**: yes.
- **You can request that data be deleted**: answer for your app as a whole.
  Touchque deletes identifications after your workspace's retention (30 to 90
  days), and you can delete a person's Device risk data at any time (see "How
  long it lasts, and how to clear it").

Also update your privacy policy to say that you use Touchque for fraud
prevention and what it receives (the table above), and assess whether you need
a prominent disclosure in the app.

## Security

- Each report is sealed by the Keystore key (ECDSA P-256 over the body's
  SHA-256, its audience, time and nonce) and encrypted end to end to Touchque's
  report key (`tqe1`: ECDH P-256, HKDF-SHA256, AES-256-GCM). A proxy or a TLS
  interception point sees neither the report nor a way to change it.
- **TLS pinning.** Connections to `touchque.com` and every subdomain are
  pinned to the root keys of Let's Encrypt (ISRG Root X1, X2, YE, YR) and
  Google Trust Services (GTS Root R1, R4), the same set as the Touchque 2FA
  mobile SDKs; Touchque only moves its certificates between these two
  certificate authorities. Android's own trust evaluation runs first (its
  trust store and your app's network security config); then the chain it
  validated must carry one of these keys (SHA-256 of the SubjectPublicKeyInfo
  of any certificate in the chain). There is no fail-open: a chain without a
  pinned key fails with `TLS_PIN_MISMATCH`, and you send no `requestId`. This
  also means a debugging proxy (for example one that installs its own CA)
  cannot read the SDK's traffic to Touchque. Hosts outside `touchque.com`,
  which only a debuggable app may use (a test server on `localhost`,
  `127.0.0.1`, `::1` or `10.0.2.2`, or another https host), use the platform's
  trust only.
- The seal key never leaves the Keystore, needs no user authentication, and is
  not part of backups. The install id and the SDK's attestation state are in
  `noBackupFilesDir`, so a backup restored to another phone does not carry them.

## Limits

- Touchque cannot link one phone across different customers' apps, and a
  factory reset starts over.
- The SDK does not fingerprint and does not detect root, Magisk, Frida or
  hooking frameworks. A hooked genuine app on a rooted phone can still vouch
  for its key.
- Leaked Android attestation keys (keyboxes) can fake "attested", "locked" and
  "verified" until Google revokes them; Touchque re-checks the shared
  certificates against Google's revocation list on every identification.
- Devices whose Keystore cannot attest send sealed, unattested reports with
  the `attest_unavailable` flag. A Keystore failure that may pass is retried
  (the next start, then 1 hour doubling to 1 day); a device that fails three
  times in a row is tested again after an OS update or a week.
- When Touchque answers `attested:false` (for example an unlocked bootloader
  or an emulator), the SDK keeps that seal key, so Touchque keeps recognising
  the install. It tests again only after an OS update, or when Touchque asks
  for it, and switches keys only if the new one is attested.
- The report's time comes from the phone's clock. A phone whose clock is more
  than 2 minutes ahead of Touchque's or 15 minutes behind it gets `SERVER`
  with `code = "report_stale"` until its clock is set right (automatic time
  fixes it).
- Custom operating systems with their own verified-boot key (for example
  GrapheneOS, `self_signed` and locked) are treated as unattested.

## Proguard / R8

Nothing is reached by reflection; `consumer-rules.pro` needs no rules.

## Example app

`example/` identifies on a button press and shows the `requestId`. Set
`SITE_KEY` and `API_BASE` in `example/build.gradle.kts`, or pass them at launch:

```
adb shell am start -n com.example.devicerisk/.MainActivity -e siteKey tqpk_…
```

A debug build of the example also takes `-e apiBase <your test API base>`
(see "API base" above for what a debuggable app accepts).

### Manual runs before a release

1. **A locked retail device (TEE):** list `com.example.devicerisk` with the
   debug keystore's SHA-256 in a test workspace, run the example, and check in
   the dashboard that the identification shows "Attested app" with TEE,
   verified boot and a locked bootloader. Run it twice: the same visitor.
   Uninstall and install again: the same visitor (`app_reinstall`).
2. **A StrongBox device (Pixel 3 or later, recent Samsung):** the hardware
   line shows StrongBox.
3. **An emulator:** the identification is "Unattested app" (`software_key` or
   no chain) with the `emulator` evidence, and never `device_rooted`.
4. **An unlocked bootloader (if one is at hand):** `device_rooted` and
   "Unattested app" (`boot_unverified`).
5. **Airplane mode during the first launch:** `identify` fails with
   `NETWORK`; on the next launch the key is attested.

## Versions and releases

Releases follow semantic versioning. Git tags are the plain version, with no
`v` prefix (for example `1.0.2`, never `v1.0.2`). The Maven coordinates name
the same version (`com.touchque:touchque-device-risk-android:<version>`), and
`CHANGELOG.md` lists the changes. To build and test the SDK yourself, see `CONTRIBUTING.md`.

## License

MIT. See `LICENSE`.
