package plus.calc.vault.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import plus.calc.core.AtRestSeal
import plus.calc.core.AuthenticationException

/**
 * [AtRestSeal] backed by the Android Keystore: every write of `slots.bin` / `index.*.bin` is
 * sealed under a brand-new hardware AES key, and once the new file is durable the older keys for
 * that file are deleted. Old copies of those files left in free flash blocks, or put back by an
 * attacker (rollback), then have no key and won't open.
 *
 * Layout: "CPW1" ‖ generation (u32) ‖ IV (12) ‖ AES-GCM ciphertext+tag, AAD = first 8 bytes ‖ file name.
 *
 * Keys live in the TEE (not StrongBox: StrongBox AES is too slow for a large index). Like
 * [HardwarePinKey] they need no user auth and survive lock-screen changes; they are erased with
 * the app's data. Honest limit: Keystore deletion removes the key blob from the file system, but a
 * forensic image taken *before* the delete, replayed into the same phone's TEE, could still use it.
 */
class HardwareAtRestSeal(vaultName: String) : AtRestSeal {
    private val prefix = "vault.atrest.$vaultName."
    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    override fun seal(name: String, plain: ByteArray): ByteArray {
        val gen = (generations(name).maxOrNull() ?: 0) + 1
        val key = generate(alias(name, gen))
        val header = MAGIC + u32(gen)
        val cipher = Cipher.getInstance(TRANSFORM).apply {
            init(Cipher.ENCRYPT_MODE, key)
            updateAAD(header + name.toByteArray(Charsets.UTF_8))
        }
        val ct = cipher.doFinal(plain)
        check(cipher.iv.size == IV_LEN)
        return header + cipher.iv + ct
    }

    override fun open(name: String, sealed: ByteArray): ByteArray {
        if (sealed.size < HEADER + IV_LEN + 16 || !sealed.copyOf(4).contentEquals(MAGIC)) {
            throw AuthenticationException("not a sealed file")
        }
        val gen = readU32(sealed, 4)
        val key = keyStore.getKey(alias(name, gen), null) as? SecretKey
            ?: throw AuthenticationException("seal key destroyed")
        return try {
            Cipher.getInstance(TRANSFORM).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, HEADER, IV_LEN))
                updateAAD(sealed.copyOf(HEADER) + name.toByteArray(Charsets.UTF_8))
            }.doFinal(sealed, HEADER + IV_LEN, sealed.size - HEADER - IV_LEN)
        } catch (e: AEADBadTagException) {
            throw AuthenticationException()
        }
    }

    override fun retire(name: String, sealed: ByteArray) {
        val current = readU32(sealed, 4)
        generations(name).filter { it < current }.forEach { keyStore.deleteEntry(alias(name, it)) }
    }

    /** Delete every seal key of this vault. Call only when creating a brand-new vault. */
    fun destroyAll() {
        keyStore.aliases().toList().filter { it.startsWith(prefix) }.forEach(keyStore::deleteEntry)
    }

    private fun alias(name: String, gen: Int) = "$prefix$name.$gen"

    private fun generations(name: String): List<Int> {
        val p = "$prefix$name."
        return keyStore.aliases().toList().mapNotNull { a ->
            if (a.startsWith(p)) a.substring(p.length).toIntOrNull() else null
        }
    }

    private fun generate(alias: String): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val HEADER = 8
        const val IV_LEN = 12
        val MAGIC = "CPW1".toByteArray(Charsets.US_ASCII)

        fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        fun readU32(b: ByteArray, off: Int) =
            ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or
                ((b[off + 2].toInt() and 0xff) shl 8) or (b[off + 3].toInt() and 0xff)
    }
}
