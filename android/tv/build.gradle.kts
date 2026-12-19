// The release version, from CI (-Pkessl.version=1.2.3): versionName, and a versionCode that
// grows with it (1.2.3 -> 1002003), since Android only updates to a higher versionCode.
val releaseVersion: String? = providers.gradleProperty("kessl.version").orNull
fun versionCodeOf(v: String): Int {
    val (major, minor, patch) = v.split(".").map { it.toInt() }
    return major * 1_000_000 + minor * 1_000 + patch
}

// The release key (CI secrets, see .github/workflows/release.yml). Without it, release builds are
// signed with the debug key: fine to install, but each machine's debug key is its own.
val keystoreFile: String? = System.getenv("ANDROID_KEYSTORE_FILE")

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.kessl.tv"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    ndkVersion = "29.0.14206865"
    defaultConfig {
        applicationId = "app.kessl.tv"
        minSdk = 28
        targetSdk = 37
        versionCode = releaseVersion?.let(::versionCodeOf) ?: 1
        versionName = releaseVersion ?: "0.2.0-dev"
    }
    signingConfigs {
        if (keystoreFile != null) {
            create("release") {
                storeFile = file(keystoreFile)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }
    buildFeatures { compose = true }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.foundation)
    implementation(libs.compose.ui)
    implementation(libs.activity.compose)
    implementation(libs.tv.material)
}
