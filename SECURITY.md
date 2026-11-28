# Security Policy

Touchque Device Risk tells your server whether the app install that signs in
is one it has seen before, and this SDK holds that install's seal key. We take
reports about it seriously and will respond quickly.

## Reporting a vulnerability

**Do not open a public GitHub issue for a security report.**

Email **security@touchque.com** with:

- A description of the issue and its impact.
- Steps to reproduce (a minimal example is ideal).
- The version affected.

We aim to acknowledge reports within 2 business days and to ship a fix or
mitigation within 90 days of a confirmed report, sooner when the severity
calls for it. We'll credit you in the release notes unless you ask us not to.

## Scope

In scope: this SDK (`com.touchque:touchque-device-risk-android`) and its
published releases. The report and its `tqe1` encryption, the Android Keystore
seal key and its Android key attestation, the install id, the app flags, the
transport and the API base rules are all fair game.

Out of scope: the Touchque API itself, the dashboard, and the Touchque server
SDKs. Report those to the same address; they are separate codebases with their
own release cycles.

## Supported versions

We support the latest major version. Fixes for older majors are made at our
discretion, by severity.

## Design notes for reviewers

- The app never holds a secret: it has only your workspace's public site key
  (`tqpk_…`). Your server reads the trusted result from Touchque by
  `requestId` (`POST /device-risk/check`) with its own API key. The
  `visitorId` and `confidence` the app sees are informational only.
- The SDK calls one route, `POST /device-risk/identify` on `apiBase`, for a
  one-time challenge, the key attestation and the reports. Every report
  carries a challenge: without one, `identify` fails. Release builds (apps
  that are not debuggable) accept only https on `touchque.com` or a
  subdomain; this is stricter than the Touchque 2FA SDKs on purpose, since
  Touchque refuses app reports sent through a proxy. A debuggable app also
  accepts any https host, and http only on `localhost`, `127.0.0.1`, `::1` and
  `10.0.2.2`. Redirects are never followed.
- Each report is encrypted for Touchque's report key (`tqe1`: P-256 ECDH,
  HKDF-SHA256, AES-256-GCM) and sealed by a P-256 signing key in the Android
  Keystore (StrongBox when the phone has one, else the TEE). The key needs no
  user authentication and never leaves the Keystore.
- The key is attested with Android key attestation over a challenge that binds
  the workspace (`SHA-256("touchque-device-key:v1\n{siteKey}\n{challenge}")`).
  Touchque checks the chain against Google's roots and revocation list, the
  package name and signing certificates you listed, and the boot state.
- The install id and the attestation state live in `noBackupFilesDir`, so a
  backup restored onto another phone does not carry them. `ANDROID_ID` is sent
  only inside the encrypted report; Touchque keeps a keyed per-workspace hash.
- TLS pinning for `touchque.com` and every subdomain, the same set as the
  Touchque 2FA mobile SDKs: ISRG Root X1, X2, YE, YR and GTS Root R1, R4 (SHA-256
  of the SubjectPublicKeyInfo). The platform's trust evaluation runs first
  (`X509TrustManagerExtensions`, which applies the app's network security
  config and returns the chain it built); then that validated chain, not the
  chain the server sent, must carry a pinned key. There is no fail-open: a
  mismatch is `TLS_PIN_MISMATCH`. Other hosts, which only a debuggable app may
  use, have the platform's trust only. This protects the attest request (the
  certificate chain travels outside the `tqe1` envelope) and the answers that
  steer the SDK (`attest:"needed"`, `attested:false`, `Retry-After`).
- A seal key that Touchque already knows is never deleted before its
  replacement is attested; `attested:false` keeps the key, so a network
  attacker or a rejected device cannot force a new key every day.
