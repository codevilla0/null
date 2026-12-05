package plus.calc.vault.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.nio.CharBuffer
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Binds the PIN to this phone's secure hardware, so a copied `slots.bin` can't be brute-forced
 * off the device.
 *
 * Before the PIN reaches PBKDF2 it is replaced by HMAC-SHA256(hardwareKey, pin). The HMAC key is
 * generated inside the Android Keystore (StrongBox when available, else the TEE) and can never
 * be exported. An attacker who images the flash gets the keyslots but not this key, so every
 * guess has to run on this phone, one Keystore call plus a full PBKDF2 at a time, behind the
 * app's lockout.
 *
 * The key deliberately has NO user-auth requirement and is NOT invalidated by biometric or
 * lock-screen changes: losing it would lose the vault, because the PIN alone no longer opens it.
 * It is destroyed with the app's data (uninstall / clear data / factory reset), same as the vault.
 */
class HardwarePinKey(private val alias: String) {

    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    /** Replace any old key with a fresh one. Call only when creating a brand-new vault. */
    fun createFresh() {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                generate(strongBox = true)
                return
            } catch (e: StrongBoxUnavailableException) {
                // No separate security chip on this phone; the TEE is still hardware-backed.
            }
        }
        generate(strongBox = false)
    }

    /**
     * The hardened PIN as 64 hex chars, to pass to the vault core in place of the raw PIN.
     * Caller must zero the result. Throws if the hardware key is missing.
     */
    fun harden(pin: CharArray): CharArray {
        val key = keyStore.getKey(alias, null) as? SecretKey
            ?: throw IllegalStateException("hardware PIN key missing")
        val buf = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(pin))
        val pw = ByteArray(buf.remaining()).also { buf.get(it) }
        if (buf.hasArray()) buf.array().fill(0)
        val mac = Mac.getInstance("HmacSHA256").apply { init(key) }.doFinal(pw)
        pw.fill(0)
        val out = CharArray(mac.size * 2)
        for (i in mac.indices) {
            val v = mac[i].toInt() and 0xff
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0f]
        }
        mac.fill(0)
        return out
    }

    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        val HEX = "0123456789abcdef".toCharArray()
    }
}
