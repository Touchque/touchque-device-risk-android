// Touchque Device Risk SDK for Android: recognises your app's installs and
// devices on sign-in, sign-up, password reset and approval, with Android key
// attestation of the report's seal key.
import com.android.build.api.artifact.SingleArtifact
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.dokka.javadoc)
    `maven-publish`
    signing
}

group = "com.touchque"
version = "1.0.0"
val sdkVersion = version.toString()

android {
    namespace = "com.touchque.devicerisk"
    // A whole API level: a minor one (36.1) would oblige every app that uses the SDK to compile against it too.
    compileSdk = 36

    defaultConfig {
        // 26: java.time, java.util.Base64 and the current Keystore behaviour.
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
        // Apps may compile against API 34 or later: the public API takes only a Context, and the SDK reaches the
        // newer Keystore APIs (33, 34) behind version checks.
        aarMetadata {
            minCompileSdk = 34
        }
        buildConfigField("String", "SDK_VERSION", "\"$sdkVersion\"")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        buildConfig = true
    }
    testOptions {
        unitTests.isReturnDefaultValues = true
    }
    lint {
        abortOnError = true
        warningsAsErrors = false
    }
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

kotlin {
    // The stdlib the POM asks for: 2.0 (what kotlinx-coroutines 1.9 needs). Language and API 1.9 keep the
    // classes readable by every Kotlin compiler that can build kotlinx-coroutines 1.9 itself (1.9 and later):
    // any app that builds com.touchque:touchque-android (Kotlin 2.2 metadata) builds this SDK too.
    coreLibrariesVersion = "2.0.21"
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_11)
        apiVersion.set(KotlinVersion.KOTLIN_1_9)
        languageVersion.set(KotlinVersion.KOTLIN_1_9)
    }
}

// The unit tests read the shared vectors and the TLS pin list in fixtures/: at the repository root, or one level
// above it when this project sits in a larger checkout. Passed as touchque.fixtures and declared as an input, so a
// changed vector or pin runs them again.
val fixtures = listOf(rootDir.resolve("fixtures"), rootDir.resolve("../fixtures").normalize())
    .firstOrNull { it.resolve("device-risk-mobile-vectors.json").isFile }
tasks.withType<Test>().configureEach {
    if (fixtures != null) {
        inputs.dir(fixtures).withPropertyName("fixtures").withPathSensitivity(PathSensitivity.RELATIVE)
        systemProperty("touchque.fixtures", fixtures.absolutePath)
    }
}

// The unit tests read the merged manifest of their variant (exactly two permissions, no <queries>).
androidComponents {
    onVariants { variant ->
        val manifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
        val testTask = "test${variant.name.replaceFirstChar { it.uppercase() }}UnitTest"
        tasks.withType<Test>().configureEach {
            if (name == testTask) {
                inputs.file(manifest).withPropertyName("mergedManifest")
                jvmArgumentProviders.add(CommandLineArgumentProvider {
                    listOf("-Dtouchque.mergedManifest=${manifest.get().asFile.absolutePath}")
                })
            }
        }
    }
}

// Javadoc jar from Dokka (Maven Central needs one).
val javadocJar by tasks.registering(Jar::class) {
    archiveClassifier.set("javadoc")
    from(tasks.named("dokkaGeneratePublicationJavadoc"))
}

// com.touchque:touchque-device-risk-android on Maven Central. `./gradlew publishToMavenLocal` publishes an
// unsigned copy for local testing; a release goes through build/staging-repo (CONTRIBUTING.md, "Releasing").
val stagingRepo = layout.buildDirectory.dir("staging-repo")
val repoUrl = "https://github.com/Touchque/touchque-device-risk-android"

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "touchque-device-risk-android"
            afterEvaluate { from(components["release"]) }
            artifact(javadocJar)
            pom {
                name.set("Touchque Device Risk SDK for Android")
                description.set("Recognises your app's installs and devices for Touchque Device Risk: an end-to-end encrypted report sealed by an Android Keystore key, with Android key attestation.")
                url.set(repoUrl)
                inceptionYear.set("2026")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                        distribution.set("repo")
                    }
                }
                // As in the other Touchque POMs on Maven Central: an id and a name, no e-mail.
                developers {
                    developer {
                        id.set("touchque")
                        name.set("Touchque")
                    }
                }
                scm {
                    url.set(repoUrl)
                    connection.set("scm:git:$repoUrl.git")
                    developerConnection.set("scm:git:ssh://git@github.com/Touchque/touchque-device-risk-android.git")
                    tag.set(sdkVersion)
                }
                issueManagement {
                    system.set("GitHub")
                    url.set("$repoUrl/issues")
                }
            }
        }
    }
    repositories {
        // A Maven repository on disk, with checksums next to every file: a Central Portal bundle is its version folder zipped.
        maven {
            name = "staging"
            url = uri(stagingRepo)
        }
    }
}

// Start from an empty staging repository, so no file of an earlier run (unsigned, another version) is bundled.
tasks.withType<PublishToMavenRepository>().configureEach {
    if (name == "publishReleasePublicationToStagingRepository") {
        val dir = stagingRepo.get().asFile
        doFirst { dir.deleteRecursively() }
    }
}

// Maven Central needs an .asc signature next to every file. The gpg command signs, so the secret key stays in
// your GnuPG keyring, and only when a key is named at publish time:
//   key:        -Psigning.gnupg.keyName=<key id or fingerprint>, or the environment variable GPG_KEY_ID
//   passphrase: gpg-agent asks for it (or GPG_PASSPHRASE from the environment; never on the command line)
// Every other build (tests, publishToMavenLocal) stays unsigned. Nothing is written to a file.
val signingKey = providers.gradleProperty("signing.gnupg.keyName")
    .orElse(providers.environmentVariable("GPG_KEY_ID"))
    .filter { it.isNotBlank() }
if (signingKey.isPresent) {
    extra["signing.gnupg.keyName"] = signingKey.get()
    providers.gradleProperty("signing.gnupg.passphrase")
        .orElse(providers.environmentVariable("GPG_PASSPHRASE"))
        .orNull?.let { extra["signing.gnupg.passphrase"] = it }
    signing {
        useGpgCmd()
        sign(publishing.publications["release"])
    }
    // The passphrase is for this run only: a build that signs never stores a configuration cache entry.
    tasks.withType<Sign>().configureEach {
        notCompatibleWithConfigurationCache("It reads the signing passphrase.")
    }
}

// The Central Portal bundle: build/central/touchque-device-risk-android-<version>-bundle.zip, the signed
// version folder of build/staging-repo (aar, sources, javadoc, module and POM, each with its .asc, .md5 and .sha1).
tasks.register<Zip>("centralBundle") {
    group = "publishing"
    description = "Publishes the signed release to build/staging-repo and zips it for a Maven Central (Central Portal) upload."
    dependsOn("publishReleasePublicationToStagingRepository")
    val versionPath = "com/touchque/touchque-device-risk-android/$sdkVersion"
    val versionDir = stagingRepo.map { it.dir(versionPath) }
    from(stagingRepo) {
        include("$versionPath/**")
        // Not part of a Central bundle: the folder-level metadata, and checksums of the signatures.
        exclude("**/maven-metadata*", "**/*.asc.*")
    }
    destinationDirectory.set(layout.buildDirectory.dir("central"))
    archiveFileName.set("touchque-device-risk-android-$sdkVersion-bundle.zip")
    doFirst {
        val files = versionDir.get().asFile.listFiles().orEmpty()
        val unsigned = files.filter { it.extension in setOf("aar", "jar", "module", "pom") && !File(it.path + ".asc").isFile }
        if (files.isEmpty() || unsigned.isNotEmpty()) {
            throw GradleException(
                "Maven Central refuses unsigned files (${unsigned.joinToString { it.name }.ifEmpty { "nothing was published" }}). " +
                    "Name the signing key with GPG_KEY_ID or -Psigning.gnupg.keyName.",
            )
        }
    }
}

dependencies {
    // api: identify is a suspend function, and apps call it from coroutines they start with kotlinx.coroutines
    // (and catch its CancellationException), so the POM lists it with compile scope, as the 2FA Android SDK does.
    api(libs.kotlinx.coroutines.android)
    // @RequiresApi for the compiler and lint only: not a runtime dependency, not in the POM.
    compileOnly(libs.androidx.annotation)
    testImplementation(libs.junit)
    // Android's org.json is a stub in unit tests; the real one for the JVM tests.
    testImplementation(libs.org.json)
}
