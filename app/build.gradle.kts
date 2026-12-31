plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "org.aegira.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.aegira.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0-alpha"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(project(":core-model"))
    implementation(project(":core-security"))
    implementation(project(":core-design"))
    implementation(project(":layer1-gate"))
    implementation(project(":layer2-brain"))
    implementation(project(":layer3-executor"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    debugImplementation(libs.androidx.compose.ui.tooling)

    testImplementation(libs.junit)
    testImplementation(libs.androidx.room.runtime)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.androidx.test.ext.junit)
    testImplementation(libs.robolectric)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:rules:1.7.0")
    androidTestImplementation(libs.androidx.room.runtime)
    androidTestImplementation(libs.androidx.room.testing)
    androidTestImplementation(libs.kotlinx.coroutines.test)
}

/**
 * Build-time Air-Gap Enforcement Gate:
 * Fails the build immediately if ANY internet, network-state, or screen-recording permission
 * ever enters the merged AndroidManifest.xml (even transitively from a dependency).
 */
val verifyAirGapManifest = tasks.register("verifyAirGapManifest") {
    group = "verification"
    description = "Fails build if INTERNET, ACCESS_NETWORK_STATE, or MEDIA_PROJECTION permissions exist in merged manifest."
    dependsOn("processDebugManifest")
    doLast {
        val manifestFile = layout.buildDirectory
            .file("intermediates/merged_manifests/debug/processDebugManifest/AndroidManifest.xml")
            .get().asFile
        if (!manifestFile.exists()) {
            throw GradleException("Air-gap check failed: merged manifest not found at ${manifestFile.path}")
        }
        val text = manifestFile.readText()
        val forbidden = listOf(
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.ACCESS_WIFI_STATE",
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.CAPTURE_VIDEO_OUTPUT"
        )
        val found = forbidden.filter { text.contains(it) }
        if (found.isNotEmpty()) {
            throw GradleException(
                "AIR-GAP VIOLATION! Forbidden permission(s) found in merged manifest: $found"
            )
        }
        logger.lifecycle("AIR-GAP VERIFIED: Zero internet or screen-recording permissions present in merged manifest.")
    }
}
