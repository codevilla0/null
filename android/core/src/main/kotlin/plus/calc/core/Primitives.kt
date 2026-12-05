package plus.calc.core

import java.nio.CharBuffer
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Ciphertext, tag, key or PIN did not verify. Never carries partial plaintext. */
class AuthenticationException(msg: String = "authentication failed") : Exception(msg)

/** Bytes are not a well-formed v1 container structure. */
class FormatException(msg: String) : Exception(msg)

internal val secureRandom = SecureRandom()

internal fun randomBytes(n: Int, random: SecureRandom = secureRandom) = ByteArray(n).also(random::nextBytes)

/** PBKDF2 over raw bytes, so PIN encoding is identical on every JVM/Android release and on iOS. */
object Pbkdf2 {
    fun hmacSha256(password: ByteArray, salt: ByteArray, iterations: Int, keyLen: Int): ByteArray {
        require(iterations >= 1) { "iterations must be >= 1" }
        require(keyLen > 0) { "keyLen must be > 0" }
        require(password.isNotEmpty()) { "password must not be empty" }
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(password, "HmacSHA256")) }
        val hLen = 32
        val out = ByteArray(keyLen)
        val u = ByteArray(hLen)
        val t = ByteArray(hLen)
        val blocks = (keyLen + hLen - 1) / hLen
        for (block in 1..blocks) {
            mac.update(salt)
            mac.update(ByteArray(4).also { it.putU32(0, block) })
            mac.doFinal(u, 0)
            u.copyInto(t)
            for (iter in 1 until iterations) {
                mac.update(u)
                mac.doFinal(u, 0)
                for (j in 0 until hLen) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val off = (block - 1) * hLen
            t.copyInto(out, off, 0, minOf(hLen, keyLen - off))
        }
        u.fill(0)
        t.fill(0)
        return out
    }
}

internal object Gcm {
    const val KEY = 32
    const val NONCE = 12
    const val TAG = 16

    fun seal(key: ByteArray, nonce: ByteArray, pt: ByteArray, aad: ByteArray, ptLen: Int = pt.size): ByteArray =
        cipher(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(pt, 0, ptLen)

    fun open(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray, ctLen: Int = ct.size): ByteArray {
        if (ctLen < TAG) throw AuthenticationException("ciphertext shorter than tag")
        return try {
            cipher(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ct, 0, ctLen)
        } catch (e: AEADBadTagException) {
            throw AuthenticationException()
        }
    }

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher {
        require(key.size == KEY) { "key must be 32 bytes" }
        require(nonce.size == NONCE) { "nonce must be 12 bytes" }
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, nonce))
            updateAAD(aad)
        }
    }
}

/** UTF-8 encode without creating an immutable String; caller must zero the result. */
internal fun CharArray.toUtf8(): ByteArray {
    val buf = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(this))
    val out = ByteArray(buf.remaining()).also { buf.get(it) }
    if (buf.hasArray()) buf.array().fill(0)
    return out
}

internal fun ByteArray.putU32(off: Int, v: Int) {
    this[off] = (v ushr 24).toByte()
    this[off + 1] = (v ushr 16).toByte()
    this[off + 2] = (v ushr 8).toByte()
    this[off + 3] = v.toByte()
}

internal fun ByteArray.getU32(off: Int): Long =
    ((this[off].toLong() and 0xff) shl 24) or ((this[off + 1].toLong() and 0xff) shl 16) or
        ((this[off + 2].toLong() and 0xff) shl 8) or (this[off + 3].toLong() and 0xff)

internal fun ByteArray.startsWith(prefix: ByteArray) =
    size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "odd hex length" }
    return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
