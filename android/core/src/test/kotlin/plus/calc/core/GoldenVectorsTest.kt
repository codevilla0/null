package plus.calc.core

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** T-XPLAT-1: the iOS suite checks the same file; both must match byte-for-byte. */
class GoldenVectorsTest {
    private val json = JSONObject(File(System.getProperty("vectors.file")).readText())

    @Test fun pbkdf2() = json.getJSONArray("pbkdf2").forEachObj {
        assertEquals(
            it.getString("dk"),
            Pbkdf2.hmacSha256(it.hex("password"), it.hex("salt"), it.getInt("iterations"), it.getInt("dkLen")).toHex(),
        )
    }

    @Test fun keyslots() = json.getJSONArray("keyslot").forEachObj {
        val pin = it.getString("pin").toCharArray()
        val slot = Keyslot.createWith(pin, it.hex("dek"), it.getInt("iterations"), it.hex("salt"), it.hex("nonce"))
        assertEquals(it.getString("keyslot"), slot.toBytes().toHex())
        assertContentEquals(it.hex("dek"), Keyslot.parse(it.hex("keyslot")).unwrap(pin))
    }

    @Test fun fileKeys() = json.getJSONArray("fileKey").forEachObj {
        val w = WrappedFileKey.wrapWith(it.hex("dek"), it.hex("fileId"), it.hex("fileKey"), it.hex("nonce"))
        assertEquals(it.getString("wrapped"), w.toBytes().toHex())
        assertContentEquals(it.hex("fileKey"), WrappedFileKey.parse(it.hex("wrapped")).unwrap(it.hex("dek")))
    }

    @Test fun blobs() = json.getJSONArray("blob").forEachObj {
        val ct = BlobCipher.encryptBytesWith(it.hex("fileKey"), it.hex("plaintext"), it.getInt("segmentSize"), it.hex("noncePrefix"))
        assertEquals(it.getString("blob"), ct.toHex())
        assertContentEquals(it.hex("plaintext"), BlobCipher.decryptToBytes(it.hex("fileKey"), it.hex("blob")))
    }
}

internal fun JSONObject.hex(k: String) = getString(k).hexToBytes()
internal inline fun org.json.JSONArray.forEachObj(f: (JSONObject) -> Unit) {
    for (i in 0 until length()) f(getJSONObject(i))
}
