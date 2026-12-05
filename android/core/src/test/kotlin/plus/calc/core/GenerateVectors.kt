package plus.calc.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Regenerates spec/vectors/v1.json. Run via `./gradlew :core:generateVectors`. Inputs are fixed. */
fun main(args: Array<String>) {
    fun bytes(n: Int, seed: Int) = ByteArray(n) { ((it * 131 + seed * 17 + 7) and 0xff).toByte() }

    val pbkdf2 = JSONArray().apply {
        for ((p, s, c) in listOf(Triple("password", "salt", 1), Triple("password", "salt", 4096), Triple("482916", "calc-salt-000001", 1000))) {
            put(JSONObject().put("password", p.toByteArray().toHex()).put("salt", s.toByteArray().toHex())
                .put("iterations", c).put("dkLen", 32)
                .put("dk", Pbkdf2.hmacSha256(p.toByteArray(), s.toByteArray(), c, 32).toHex()))
        }
    }
    val keyslot = JSONArray().apply {
        for ((i, pin) in listOf("482916", "0000", "12345678901234567890123456789012").withIndex()) {
            val dek = bytes(32, i); val salt = bytes(16, 10 + i); val nonce = bytes(12, 20 + i)
            put(JSONObject().put("pin", pin).put("dek", dek.toHex()).put("iterations", 1000)
                .put("salt", salt.toHex()).put("nonce", nonce.toHex())
                .put("keyslot", Keyslot.createWith(pin.toCharArray(), dek, 1000, salt, nonce).toBytes().toHex()))
        }
    }
    val fileKey = JSONArray().apply {
        val dek = bytes(32, 30); val id = bytes(16, 31); val fk = bytes(32, 32); val nonce = bytes(12, 33)
        put(JSONObject().put("dek", dek.toHex()).put("fileId", id.toHex()).put("fileKey", fk.toHex())
            .put("nonce", nonce.toHex()).put("wrapped", WrappedFileKey.wrapWith(dek, id, fk, nonce).toBytes().toHex()))
    }
    val blob = JSONArray().apply {
        for ((i, n) in listOf(0, 1, 1024, 2500).withIndex()) {
            val fk = bytes(32, 40 + i); val prefix = bytes(7, 50 + i); val pt = bytes(n, 60 + i)
            put(JSONObject().put("fileKey", fk.toHex()).put("segmentSize", 1024).put("noncePrefix", prefix.toHex())
                .put("plaintext", pt.toHex()).put("blob", BlobCipher.encryptBytesWith(fk, pt, 1024, prefix).toHex()))
        }
    }
    val out = JSONObject()
        .put("format", "calculator-plus container v1 — see spec/CONTAINER_FORMAT.md")
        .put("pbkdf2", pbkdf2).put("keyslot", keyslot).put("fileKey", fileKey).put("blob", blob)
    File(args[0]).apply { parentFile.mkdirs() }.writeText(out.toString(2) + "\n")
    println("wrote ${args[0]}")
}
