# Contributing

Thanks for considering a contribution to Touchque Device Risk for Android
(`com.touchque:touchque-device-risk-android`).

## Setup

You need JDK 17 or later (21 recommended) and the Android SDK with platform 36.
Point Gradle at the SDK with the `ANDROID_HOME` environment variable, or open
the project in Android Studio, which writes `local.properties`. That file holds
a path on your machine: it is ignored by git, so never commit or copy it.

## Running tests

```bash
./gradlew :devicerisk:test
```

These JVM tests check the SDK byte for byte against the shared vectors in
`fixtures/device-risk-mobile-vectors.json` (the body and report format, the
seal message, the `tqe1` envelope, HKDF, DER to P1363 and the attest
challenge). Touchque's server and the iOS SDK use the same vectors. The tests
also cover the attest rules, the app flags, the API base rules and the merged
manifest (exactly two permissions, no `<queries>`). `TlsPinsTest` checks that
the pinned root keys and hosts are exactly those of
`fixtures/mobile-tls-pins.json`, the file the Touchque 2FA mobile SDKs and the
iOS SDK check too.

## Checking a change the way CI does

```bash
./gradlew :devicerisk:test lint assembleRelease publishReleasePublicationToStagingRepository
```

## Making a change

1. The vectors in `fixtures/` describe Touchque's protocol. A change that needs
   different vectors changes the protocol: open an issue first. Never change a
   vector to make a test pass.
2. Add tests. A behaviour change without a test won't be merged.
3. Add a line to `CHANGELOG.md` (Keep a Changelog format) under the top
   version heading, or under a new `## [Unreleased]` heading after a release.
4. Keep code, comments, docs, tests and error messages in English.
5. Add no dependency beyond `kotlinx-coroutines-android`, no permission beyond
   `INTERNET` and `ACCESS_NETWORK_STATE`, and no `<queries>`. Keep `compileSdk`
   a whole API level (a minor such as 36.1 would oblige every app to compile
   against it) and Kotlin language/API 1.9.
6. Lint must stay free of errors (`./gradlew lint`).

## Pull requests

- Describe what changed and why. If it's a breaking change, say so and explain
  the migration.
- CI must pass.

## Releasing (maintainers)

Tags are the plain version with no `v` prefix (`1.0.0`). Before tagging,
`version` in `devicerisk/build.gradle.kts` and a dated `## [x.y.z] — YYYY-MM-DD`
heading in `CHANGELOG.md` must name the same version; CI checks both and
refuses a tag that does not match. A published tag never moves.

Releases go to Maven Central. Signing uses the `gpg` command with a key from
your GnuPG keyring, named at publish time only; the passphrase is never
written to a file:

```bash
GPG_KEY_ID=<key id or fingerprint> ./gradlew :devicerisk:centralBundle
```

gpg-agent asks for the passphrase. Never put it on the command line (it would
stay in your shell history and show in the process list). If you must pass it
from the environment, read it without echo first:
`read -rs GPG_PASSPHRASE && export GPG_PASSPHRASE`. `-Psigning.gnupg.keyName=…`
works in place of `GPG_KEY_ID`. This publishes the signed release
to `devicerisk/build/staging-repo` and zips its version folder (AAR, sources and
javadoc jars, Gradle module and POM, each with its `.asc` signature and `.md5`
and `.sha1` checksums) into
`devicerisk/build/central/touchque-device-risk-android-<version>-bundle.zip`,
ready for a Central Portal upload. The task refuses to zip unsigned files.

## Reporting a security issue

Please don't open a public issue: see [SECURITY.md](SECURITY.md).
