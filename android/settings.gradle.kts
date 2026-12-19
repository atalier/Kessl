pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "kessl-android"

// core: the Rust library (crates/kessl-android) and what both apps share. tv and phone: one app
// each, with their own interface and input.
include(":core", ":tv", ":phone")
