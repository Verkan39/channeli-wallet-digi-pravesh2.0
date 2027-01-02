package com.img.channeliwallet

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The wallet's device key, held in the Android Keystore.
 *
 * Android only hands back what Android produces: the public key as X.509
 * SubjectPublicKeyInfo and signatures as ASN.1 DER. The Dart side checks and
 * converts both (to a JWK and to 64-byte R‖S), so the encoding rules live in
 * one place and are unit-tested there.
 *
 * Errors use stable codes that the Dart side maps to [HolderKeyError].
 */
class HolderKeyChannel(private val activity: FragmentActivity) : MethodChannel.MethodCallHandler {

    companion object {
        const val NAME = "channeli_wallet/holder_key"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALLOWED = BIOMETRIC_STRONG or DEVICE_CREDENTIAL
    }

    private class KeyError(val code: String, message: String, cause: Throwable? = null) :
        Exception(message, cause)

    // Keystore work (key generation can take a second on StrongBox) runs off
    // the main thread; replies and the prompt run on it.
    private val worker = Executors.newSingleThreadExecutor()
    private val main = ContextCompat.getMainExecutor(activity)

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "status" -> result.success(status())
            "createKey" -> background(result) {
                createKey(
                    alias = call.argument<String>("alias")!!,
                    challenge = call.argument<ByteArray>("challenge"),
                    requireAuth = call.argument<Boolean>("requireAuth") ?: true,
                )
            }
            "hasKey" -> background(result) { keyStore().containsAlias(call.argument<String>("alias")!!) }
            "publicKey" -> background(result) { certificate(call.argument("alias")!!).publicKey.encoded }
            "attestationChain" -> background(result) {
                val alias = call.argument<String>("alias")!!
                val chain = keyStore().getCertificateChain(alias)
                    ?: throw KeyError("key_missing", "No key named $alias.")
                chain.map { it.encoded }
            }
            "details" -> background(result) { details(call.argument("alias")!!) }
            "deleteKey" -> background(result) {
                keyStore().deleteEntry(call.argument<String>("alias")!!)
                null
            }
            "sign" -> sign(
                alias = call.argument("alias")!!,
                data = call.argument("data")!!,
                title = call.argument("title")!!,
                subtitle = call.argument("subtitle"),
                result = result,
            )
            else -> result.notImplemented()
        }
    }

    private fun status(): Map<String, Any> {
        val keyguard = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val canAuthenticate = BiometricManager.from(activity).canAuthenticate(ALLOWED)
        return mapOf(
            "deviceSecure" to keyguard.isDeviceSecure,
            "canAuthenticate" to (canAuthenticate == BiometricManager.BIOMETRIC_SUCCESS),
            "hasStrongBox" to activity.packageManager.hasSystemFeature(
                PackageManager.FEATURE_STRONGBOX_KEYSTORE,
            ),
        )
    }

    private fun createKey(alias: String, challenge: ByteArray?, requireAuth: Boolean): Map<String, Any> {
        if (requireAuth) {
            val keyguard = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
            if (!keyguard.isDeviceSecure) {
                throw KeyError("no_screen_lock", "Set a screen lock (PIN, pattern or password) first.")
            }
        }
        val hasStrongBox = activity.packageManager.hasSystemFeature(
            PackageManager.FEATURE_STRONGBOX_KEYSTORE,
        )
        try {
            generate(alias, challenge, requireAuth, strongBox = hasStrongBox)
        } catch (e: StrongBoxUnavailableException) {
            generate(alias, challenge, requireAuth, strongBox = false)
        } catch (e: ProviderException) {
            // Some phones advertise StrongBox but can't make this key there.
            if (!hasStrongBox) throw e
            generate(alias, challenge, requireAuth, strongBox = false)
        }
        return details(alias)
    }

    private fun generate(alias: String, challenge: ByteArray?, requireAuth: Boolean, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
        if (challenge != null) spec.setAttestationChallenge(challenge)
        if (requireAuth) {
            spec.setUserAuthenticationRequired(true)
                // 0 seconds: every signature needs its own fingerprint or PIN.
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                // Decided: adding a fingerprint keeps the wallet working.
                .setInvalidatedByBiometricEnrollment(false)
                .setUnlockedDeviceRequired(true)
        }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).run {
            initialize(spec.build())
            generateKeyPair()
        }
    }

    private fun details(alias: String): Map<String, Any> {
        val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
            .getKeySpec(privateKey(alias), KeyInfo::class.java)
        val level = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted_environment"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "unknown"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "trusted_environment" else "software"
        }
        return mapOf(
            "securityLevel" to level,
            "userAuthRequired" to info.isUserAuthenticationRequired,
            "authTimeoutSeconds" to info.userAuthenticationValidityDurationSeconds,
            "invalidatedByNewBiometrics" to info.isInvalidatedByBiometricEnrollment,
        )
    }

    private fun sign(
        alias: String,
        data: ByteArray,
        title: String,
        subtitle: String?,
        result: MethodChannel.Result,
    ) {
        val replied = AtomicBoolean(false)
        fun fail(code: String, message: String) {
            if (replied.compareAndSet(false, true)) result.error(code, message, null)
        }
        fun finish(signature: Signature) = worker.execute {
            try {
                signature.update(data)
                val der = signature.sign()
                main.execute { if (replied.compareAndSet(false, true)) result.success(der) }
            } catch (e: Exception) {
                main.execute { fail("failed", "Signing failed: ${e.javaClass.simpleName}") }
            }
        }

        val signature = Signature.getInstance("SHA256withECDSA")
        val needsAuth: Boolean
        try {
            val key = privateKey(alias)
            needsAuth = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                .getKeySpec(key, KeyInfo::class.java).isUserAuthenticationRequired
            signature.initSign(key)
        } catch (e: KeyPermanentlyInvalidatedException) {
            return fail("key_invalidated", "The screen lock changed, so this key no longer works.")
        } catch (e: KeyError) {
            return fail(e.code, e.message ?: e.code)
        } catch (e: Exception) {
            return fail("failed", "Could not start signing: ${e.javaClass.simpleName}")
        }
        if (!needsAuth) return finish(signature)

        val prompt = BiometricPrompt(activity, main, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(auth: BiometricPrompt.AuthenticationResult) {
                val unlocked = auth.cryptoObject?.signature
                if (unlocked == null) fail("failed", "Android returned no signature object.")
                else finish(unlocked)
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                fail(promptErrorCode(code), message.toString())
            }
            // onAuthenticationFailed (a finger that didn't match) keeps the
            // prompt open for another try, so nothing to do here.
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .apply { if (subtitle != null) setSubtitle(subtitle) }
            // Fingerprint, or the phone's PIN/pattern/password as the fallback.
            .setAllowedAuthenticators(ALLOWED)
            .setConfirmationRequired(false)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
    }

    private fun promptErrorCode(code: Int): String = when (code) {
        BiometricPrompt.ERROR_USER_CANCELED,
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_CANCELED,
        BiometricPrompt.ERROR_TIMEOUT -> "cancelled"
        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "locked_out"
        BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> "no_screen_lock"
        BiometricPrompt.ERROR_HW_UNAVAILABLE,
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_NO_BIOMETRICS -> "auth_unavailable"
        else -> "failed"
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun privateKey(alias: String): PrivateKey =
        keyStore().getKey(alias, null) as? PrivateKey
            ?: throw KeyError("key_missing", "No key named $alias.")

    private fun certificate(alias: String) =
        keyStore().getCertificate(alias) ?: throw KeyError("key_missing", "No key named $alias.")

    private fun background(result: MethodChannel.Result, work: () -> Any?) = worker.execute {
        try {
            val value = work()
            main.execute { result.success(value) }
        } catch (e: KeyError) {
            main.execute { result.error(e.code, e.message, null) }
        } catch (e: StrongBoxUnavailableException) {
            main.execute { result.error("failed", "StrongBox unavailable.", null) }
        } catch (e: ProviderException) {
            // Typically: this phone can't attest keys or lacks hardware support.
            main.execute { result.error("key_generation_failed", e.message ?: "Keystore error.", null) }
        } catch (e: Exception) {
            main.execute { result.error("failed", "${e.javaClass.simpleName}: ${e.message}", null) }
        }
    }
}
