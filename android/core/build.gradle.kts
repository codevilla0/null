// Pure-JVM crypto + container format. No Android, no network, no third-party runtime deps.
plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.json:json:20240303")
}

val vectorsFile = rootProject.projectDir.resolve("../spec/vectors/v1.json")

tasks.test {
    useJUnitPlatform()
    systemProperty("vectors.file", vectorsFile.absolutePath)
    maxHeapSize = "256m" // streaming tests must pass well under this
}

// One-off: regenerate spec/vectors/v1.json from the Kotlin implementation.
tasks.register<JavaExec>("generateVectors") {
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("plus.calc.core.GenerateVectorsKt")
    args(vectorsFile.absolutePath)
}
