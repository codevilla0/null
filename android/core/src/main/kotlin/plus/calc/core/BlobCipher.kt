package plus.calc.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom

/**
 * Segmented AES-256-GCM (STREAM construction). Memory use is two segments regardless of file size.
 * Layout: spec/CONTAINER_FORMAT.md § Blob.
 */
object BlobCipher {
    const val HEADER_SIZE = 15
    const val DEFAULT_SEGMENT_SIZE = 1 shl 20
    const val MIN_SEGMENT_SIZE = 1024
    const val MAX_SEGMENT_SIZE = 16 shl 20
    private val MAGIC = "CPB1".toByteArray(Charsets.US_ASCII)

    fun encrypt(
        fileKey: ByteArray,
        input: InputStream,
        output: OutputStream,
        segmentSize: Int = DEFAULT_SEGMENT_SIZE,
        random: SecureRandom = secureRandom,
    ) = encryptWith(fileKey, input, output, segmentSize, randomBytes(7, random))

    /**
     * Writes plaintext segment by segment as each one verifies. If this throws, everything already
     * written to [output] must be discarded (write to a temp file, rename on success).
     */
    fun decrypt(fileKey: ByteArray, input: InputStream, output: OutputStream) {
        val header = input.readNBytes(HEADER_SIZE)
        if (header.size != HEADER_SIZE) throw FormatException("blob shorter than header")
        if (!header.startsWith(MAGIC)) throw FormatException("bad blob magic")
        val segmentSize = header.getU32(4)
        if (segmentSize !in MIN_SEGMENT_SIZE..MAX_SEGMENT_SIZE) throw FormatException("segment size out of range")
        val chunk = segmentSize.toInt() + Gcm.TAG
        val prefix = header.copyOfRange(8, 15)
        var cur = ByteArray(chunk)
        var next = ByteArray(chunk)
        var curLen = input.readNBytes(cur, 0, chunk)
        var index = 0
        while (true) {
            var nextLen = 0
            val last = curLen < chunk || input.readNBytes(next, 0, chunk).also { nextLen = it } == 0
            val pt = Gcm.open(fileKey, nonce(prefix, index, last), cur, header, curLen)
            output.write(pt)
            pt.fill(0)
            if (last) break
            cur = next.also { next = cur }
            curLen = nextLen
            index = Math.addExact(index, 1)
        }
        cur.fill(0)
        next.fill(0)
    }

    fun encryptBytes(fileKey: ByteArray, plaintext: ByteArray, segmentSize: Int = DEFAULT_SEGMENT_SIZE): ByteArray =
        ByteArrayOutputStream().also { encrypt(fileKey, ByteArrayInputStream(plaintext), it, segmentSize) }.toByteArray()

    /** Returns plaintext only if the whole blob verifies (for thumbnails and in-memory viewing). */
    fun decryptToBytes(fileKey: ByteArray, blob: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        try {
            decrypt(fileKey, ByteArrayInputStream(blob), out)
        } catch (e: Exception) {
            out.reset()
            throw e
        }
        return out.toByteArray()
    }

    internal fun encryptBytesWith(fileKey: ByteArray, plaintext: ByteArray, segmentSize: Int, noncePrefix: ByteArray): ByteArray =
        ByteArrayOutputStream().also { encryptWith(fileKey, ByteArrayInputStream(plaintext), it, segmentSize, noncePrefix) }.toByteArray()

    private fun encryptWith(fileKey: ByteArray, input: InputStream, output: OutputStream, segmentSize: Int, noncePrefix: ByteArray) {
        require(fileKey.size == Gcm.KEY) { "file key must be 32 bytes" }
        require(segmentSize in MIN_SEGMENT_SIZE..MAX_SEGMENT_SIZE) { "segment size out of range" }
        require(noncePrefix.size == 7)
        val header = ByteArray(HEADER_SIZE)
        MAGIC.copyInto(header)
        header.putU32(4, segmentSize)
        noncePrefix.copyInto(header, 8)
        output.write(header)

        var cur = ByteArray(segmentSize)
        var next = ByteArray(segmentSize)
        var curLen = input.readNBytes(cur, 0, segmentSize)
        var index = 0
        while (true) {
            var nextLen = 0
            val last = curLen < segmentSize || input.readNBytes(next, 0, segmentSize).also { nextLen = it } == 0
            output.write(Gcm.seal(fileKey, nonce(noncePrefix, index, last), cur, header, curLen))
            if (last) break
            cur = next.also { next = cur }
            curLen = nextLen
            index = Math.addExact(index, 1)
        }
        cur.fill(0)
        next.fill(0)
    }

    private fun nonce(prefix: ByteArray, index: Int, last: Boolean) = ByteArray(Gcm.NONCE).also {
        prefix.copyInto(it)
        it.putU32(7, index)
        it[11] = if (last) 1 else 0
    }
}
