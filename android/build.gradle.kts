// Root build. Plugins declared here so AGP and Kotlin share one classloader.
plugins {
    kotlin("jvm") version "1.9.24" apply false
    id("com.android.application") version "8.3.2" apply false
    kotlin("android") version "1.9.24" apply false
}
