plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "com.img.channeliwallet"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.img.channeliwallet"
        // Android 11: the oldest version with the Keystore features the
        // wallet relies on (per-use biometric keys, key attestation).
        minSdk = 30
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildFeatures {
        // Needed for the per-flavour app name (resValue below).
        resValues = true
    }

    // The package IDs must match the backend's WALLET_ANDROID_PACKAGES, which
    // the issuer checks in the key attestation to accept only the genuine app.
    flavorDimensions += "environment"
    productFlavors {
        create("stage") {
            dimension = "environment"
            applicationIdSuffix = ".stage"
            resValue("string", "app_name", "Channel i Wallet (stage)")
        }
        create("prod") {
            dimension = "environment"
            applicationIdSuffix = ".prod"
            resValue("string", "app_name", "Channel i Wallet")
        }
    }

    buildTypes {
        release {
            // TODO(W6): sign release builds with the wallet's own key; its
            // certificate digest goes into WALLET_ANDROID_CERT_DIGESTS.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // BiometricPrompt: the fingerprint / PIN sheet that unlocks each signature.
    implementation("androidx.biometric:biometric:1.1.0")
}
