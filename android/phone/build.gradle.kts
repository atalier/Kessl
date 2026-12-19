plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// The phone app: touch interface and input of its own, on the same core as the TV app.
// Only a placeholder for now (the TV app comes first).
android {
    namespace = "app.kessl.phone"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    ndkVersion = "29.0.14206865"
    defaultConfig {
        applicationId = "app.kessl.phone"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.2.0"
    }
    buildFeatures { compose = true }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
}
