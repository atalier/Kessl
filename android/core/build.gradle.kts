import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.kessl.core"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    ndkVersion = "29.0.14206865"
    defaultConfig {
        minSdk = 28
        consumerProguardFiles("consumer-rules.pro")
    }
}

/**
 * Builds crates/kessl-android (libkessl.so) for the Android ABIs with cargo-ndk, always
 * optimized: a debug build is ten times slower and a hundred megabytes larger.
 */
abstract class CargoNdkTask : DefaultTask() {
    @get:Internal abstract val workspace: DirectoryProperty
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val ndkDir: Property<String>
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: org.gradle.api.file.ConfigurableFileCollection
    @get:OutputDirectory abstract val outDir: DirectoryProperty
    @get:Inject abstract val exec: ExecOperations

    @TaskAction
    fun build() {
        val args = mutableListOf("ndk")
        abis.get().forEach { args += listOf("-t", it) }
        args += listOf("-P", "28", "-o", outDir.get().asFile.absolutePath, "build", "--release", "-p", "kessl-android")
        exec.exec {
            workingDir = workspace.get().asFile
            executable = "cargo"
            args(args)
            environment("ANDROID_NDK_HOME", ndkDir.get())
        }
    }
}

val repo = rootProject.layout.projectDirectory.dir("..")
val cargoNdk = tasks.register<CargoNdkTask>("cargoNdk") {
    workspace.set(repo)
    abis.set(providers.gradleProperty("kessl.abis").map { p -> p.split(",").map { it.trim() }.filter { it.isNotEmpty() } })
    ndkDir.set(androidComponents.sdkComponents.ndkDirectory.map { it.asFile.absolutePath })
    // the Rust sources of the crates it is built from (Cargo decides what to rebuild)
    sources.from(
        repo.files("Cargo.toml", "Cargo.lock"),
        repo.dir("crates").asFileTree.matching { include("kessl-android/**", "kessl-client-core/**", "kessl-net/**", "kessl-proto/**"); exclude("**/target/**") },
    )
    outDir.set(layout.buildDirectory.dir("rust/jniLibs"))
}

/**
 * Kessl's license and the third-party notices (cargo-about, see about.toml), as assets of the
 * apps: legal/LICENSE.txt and legal/THIRD-PARTY-NOTICES.html. CI passes the notices with
 * -Pkessl.notices=<file>; without it, only the license.
 */
abstract class LegalAssetsTask : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: org.gradle.api.file.ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.NONE)
    abstract val notices: org.gradle.api.file.ConfigurableFileCollection
    @get:OutputDirectory abstract val outDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val dir = outDir.get().dir("legal").asFile
        dir.deleteRecursively()
        dir.mkdirs()
        license.singleFile.copyTo(dir.resolve("LICENSE.txt"))
        notices.files.firstOrNull()?.copyTo(dir.resolve("THIRD-PARTY-NOTICES.html"))
    }
}

val legalAssets = tasks.register<LegalAssetsTask>("legalAssets") {
    license.from(repo.file("LICENSE"))
    // a provider without a value fails the build: only when given
    providers.gradleProperty("kessl.notices").orNull?.let { notices.from(rootProject.file(it)) }
    outDir.set(layout.buildDirectory.dir("generated/legal"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoNdk, CargoNdkTask::outDir)
        variant.sources.assets?.addGeneratedSourceDirectory(legalAssets, LegalAssetsTask::outDir)
    }
}
