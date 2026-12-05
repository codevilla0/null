pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        id("com.android.application") version "8.3.2"
        kotlin("android") version "1.9.24"
        kotlin("jvm") version "1.9.24"
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "calculator-plus"
include(":core")

// The Android app module needs network access to fetch CameraX/Compose. Uncomment on an online
// machine (Android Studio) to build/run the app; the offline `:core` unit tests do not need it.
include(":app")
