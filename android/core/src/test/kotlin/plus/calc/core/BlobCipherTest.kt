package plus.calc.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class BlobCipherTest {
    private val key = ByteArray(32) { (it * 7).toByte() }
    private val seg = 1024

    private fun enc(pt: ByteArray, segmentSize: Int = seg) = BlobCipher.encryptBytes(key, pt, segmentSize)
    private fun dec(ct: ByteArray) = BlobCipher.decryptToBytes(key, ct)

    @Test fun roundTripBoundarySizes() {
        for (n in listOf(0, 1, seg - 1, seg, seg + 1, 2 * seg, 3 * seg + 17)) {
            val pt = Random(n).nextBytes(n)
            val ct = enc(pt)
            val segments = if (n == 0) 1 else (n + seg - 1) / seg
            assertEquals(BlobCipher.HEADER_SIZE + n + 16 * segments, ct.size, "size for n=$n")
            assertContentEquals(pt, dec(ct), "n=$n")
        }
    }

    @Test fun freshNoncePrefixEachTime() {
        val pt = ByteArray(100)
        val prefixes = HashSet<String>()
        repeat(10_000) { prefixes += enc(pt).copyOfRange(8, 15).toHex() }
        assertEquals(10_000, prefixes.size)
        assertFalse(enc(pt).contentEquals(enc(pt)))
    }

    @Test fun everyBitFlipIsRejected() {
        val ct = enc(Random(1).nextBytes(2 * seg + 5))
        for (i in ct.indices) {
            val t = ct.copyOf().also { it[i] = (it[i].toInt() xor 0x80).toByte() }
            assertFailsWith<Exception>("byte $i") { dec(t) }
        }
    }

    @Test fun truncationAtSegmentBoundaryIsRejected() {
        val ct = enc(Random(2).nextBytes(3 * seg))
        val chunk = seg + 16
        for (k in 1..2) {
            assertFailsWith<AuthenticationException>("kept $k segments") {
                dec(ct.copyOf(BlobCipher.HEADER_SIZE + k * chunk))
            }
        }
        assertFailsWith<Exception> { dec(ct.copyOf(BlobCipher.HEADER_SIZE)) }
        assertFailsWith<Exception> { dec(ct.copyOf(ct.size - 1)) }
    }

    @Test fun reorderDuplicateAndAppendAreRejected() {
        val ct = enc(Random(3).nextBytes(3 * seg))
        val h = BlobCipher.HEADER_SIZE
        val c = seg + 16
        fun s(i: Int) = ct.copyOfRange(h + i * c, h + (i + 1) * c)
        val header = ct.copyOf(h)
        assertFailsWith<AuthenticationException> { dec(header + s(1) + s(0) + s(2)) }
        assertFailsWith<AuthenticationException> { dec(header + s(0) + s(0) + s(1) + s(2)) }
        assertFailsWith<AuthenticationException> { dec(ct + ByteArray(1)) }
        assertFailsWith<AuthenticationException> { dec(ct + s(2)) }
    }

    @Test fun wrongKeyIsRejected() {
        val ct = enc(ByteArray(10))
        assertFailsWith<AuthenticationException> { BlobCipher.decryptToBytes(ByteArray(32), ct) }
    }

    @Test fun headerValidation() {
        val ct = enc(ByteArray(10))
        assertFailsWith<FormatException> { dec(ct.copyOf().also { it[0] = 0 }) }
        assertFailsWith<FormatException> { dec(ct.copyOf().also { it.putU32(4, 1023) }) }
        assertFailsWith<FormatException> { dec(ct.copyOf().also { it.putU32(4, (16 shl 20) + 1) }) }
        assertFailsWith<FormatException> { dec(ct.copyOf(14)) }
        assertFailsWith<IllegalArgumentException> { enc(ByteArray(1), 512) }
        assertFailsWith<IllegalArgumentException> { BlobCipher.encryptBytes(ByteArray(16), ByteArray(1)) }
    }

    /** T-CRY-1: large files stream in bounded memory (test JVM heap is capped at 256 MB). */
    @Test fun streamsLargeFileInBoundedMemory() {
        val size = 600L * 1024 * 1024 // > test heap, so any whole-file buffering would OOM
        val ptHash = MessageDigest.getInstance("SHA-256")
        val ctSink = PipeBuffer()
        BlobCipher.encrypt(key, PatternStream(size, ptHash), ctSink.out)
        val outHash = MessageDigest.getInstance("SHA-256")
        val outCount = CountingSink(outHash)
        BlobCipher.decrypt(key, ctSink.input(), outCount)
        assertEquals(size, outCount.count)
        assertContentEquals(ptHash.digest(), outHash.digest())
    }

    // --- helpers: generate / store / verify 600 MB without holding it in RAM ---

    /** Deterministic byte stream that hashes what it emits. */
    private class PatternStream(private val size: Long, private val md: MessageDigest) : InputStream() {
        private var pos = 0L
        override fun read(): Int = throw UnsupportedOperationException()
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= size) return -1
            val n = minOf(len.toLong(), size - pos).toInt()
            for (i in 0 until n) b[off + i] = ((pos + i) * 31 ushr 3).toByte()
            md.update(b, off, n); pos += n
            return n
        }
    }

    private class CountingSink(private val md: MessageDigest) : OutputStream() {
        var count = 0L
        override fun write(b: Int) = throw UnsupportedOperationException()
        override fun write(b: ByteArray, off: Int, len: Int) { md.update(b, off, len); count += len }
    }

    /** Spills ciphertext to a temp file so the test itself stays in bounded memory. */
    private class PipeBuffer {
        private val file = kotlin.io.path.createTempFile("blob", ".bin").toFile().also { it.deleteOnExit() }
        val out: OutputStream = file.outputStream().buffered()
        fun input(): InputStream { out.close(); return file.inputStream().buffered() }
    }

    @Test fun streamApiMatchesBytesApi() {
        val pt = Random(4).nextBytes(5000)
        val bos = ByteArrayOutputStream()
        BlobCipher.encrypt(key, ByteArrayInputStream(pt), bos, seg)
        assertContentEquals(pt, dec(bos.toByteArray()))
    }
}
