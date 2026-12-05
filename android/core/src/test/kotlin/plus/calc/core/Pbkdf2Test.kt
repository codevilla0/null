package plus.calc.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Pbkdf2Test {
    private fun dk(p: String, s: String, c: Int, len: Int) =
        Pbkdf2.hmacSha256(p.toByteArray(), s.toByteArray(), c, len).toHex()

    // Published PBKDF2-HMAC-SHA256 test vectors (RFC 7914 §11 and widely used RFC 6070-style set).
    @Test fun knownVectors() {
        assertEquals("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", dk("password", "salt", 1, 32))
        assertEquals("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", dk("password", "salt", 2, 32))
        assertEquals("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a", dk("password", "salt", 4096, 32))
        assertEquals("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
            Pbkdf2.hmacSha256("passwd".toByteArray(), "salt".toByteArray(), 1, 64).toHex())
    }

    @Test fun multiBlockOutputTruncates() {
        assertEquals(dk("password", "salt", 2, 40).substring(0, 64), dk("password", "salt", 2, 32))
    }

    @Test fun rejectsBadParams() {
        assertFailsWith<IllegalArgumentException> { Pbkdf2.hmacSha256(byteArrayOf(1), byteArrayOf(1), 0, 32) }
        assertFailsWith<IllegalArgumentException> { Pbkdf2.hmacSha256(ByteArray(0), byteArrayOf(1), 1, 32) }
    }
}
