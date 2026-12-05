package plus.calc.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * On-disk vault built on the crypto core. Platform code (Android/iOS) points this at a private,
 * app-only directory (`filesDir`, mode 0700 — not visible to MediaStore or other apps).
 *
 * Layout under [root]:
 * ```
 *   slots.bin     real keyslot (85) ‖ decoy keyslot (85)        — both always present
 *   index.a.bin   encrypted metadata for the real vault          — both always present
 *   index.b.bin   encrypted metadata for the decoy vault
 *   blobs/<id>.bin        per-file ciphertext (own key)
 *   blobs/<id>.thumb.bin  per-file thumbnail ciphertext (own key)
 * ```
 * The index and every blob are AES-256-GCM; file names on disk are random 16-byte ids, so no
 * original name, type, or JPEG marker ever touches the filesystem in the clear.
 */
object VaultStore {
    private const val INDEX_VERSION = 1
    private val INDEX_MAGIC = "CPI1".toByteArray(Charsets.US_ASCII)

    private class Slots(val real: Keyslot, val decoy: Keyslot)

    /** Shortest PIN accepted for the real vault. The duress PIN has no minimum. */
    const val MIN_PIN_LENGTH = 6

    fun create(
        root: File,
        realPin: CharArray,
        decoyPin: CharArray?,
        iterations: Int = Keyslot.DEFAULT_ITERATIONS,
        seal: AtRestSeal = AtRestSeal.None,
    ) {
        require(realPin.size >= MIN_PIN_LENGTH) { "PIN must be at least $MIN_PIN_LENGTH characters" }
        require(!root.exists() || root.listFiles().isNullOrEmpty()) { "vault directory must be empty" }
        root.mkdirs()
        File(root, "blobs").mkdirs()
        val setup = Unlocker.setup(realPin, decoyPin, iterations)
        writeSlots(root, setup.real, setup.decoy, seal)
        writeIndex(root, "index.a.bin", setup.realDek, emptyList(), seal)
        writeIndex(root, "index.b.bin", setup.decoyDek, emptyList(), seal)
        setup.realDek.fill(0)
        setup.decoyDek.fill(0)
    }

    /** @return a session on success, or null if the PIN matched neither slot. Caller must [VaultSession.close]. */
    fun unlock(root: File, pin: CharArray, seal: AtRestSeal = AtRestSeal.None): VaultSession? {
        val slots = readSlots(root, seal)
        val res = Unlocker.unlock(pin, slots.real, slots.decoy) ?: return null
        val indexFile = if (res.kind == SlotKind.REAL) "index.a.bin" else "index.b.bin"
        return VaultSession(root, res.kind, res.dek, indexFile, seal)
    }

    /**
     * @throws AuthenticationException if [oldPin] is wrong.
     * @throws PinConflictException if [newPin] already opens the other vault (e.g. the duress PIN),
     *   which would otherwise silently disable that vault.
     */
    fun changePin(
        root: File,
        oldPin: CharArray,
        newPin: CharArray,
        iterations: Int = Keyslot.DEFAULT_ITERATIONS,
        seal: AtRestSeal = AtRestSeal.None,
    ) {
        val slots = readSlots(root, seal)
        val res = Unlocker.unlock(oldPin, slots.real, slots.decoy) ?: throw AuthenticationException()
        try {
            val other = if (res.kind == SlotKind.REAL) slots.decoy else slots.real
            val clash = try { other.unwrap(newPin) } catch (e: AuthenticationException) { null }
            if (clash != null) { clash.fill(0); throw PinConflictException() }
            if (res.kind == SlotKind.REAL) {
                require(newPin.size >= MIN_PIN_LENGTH) { "PIN must be at least $MIN_PIN_LENGTH characters" }
                writeSlots(root, Keyslot.create(newPin, res.dek, iterations), slots.decoy, seal)
            } else {
                writeSlots(root, slots.real, Keyslot.create(newPin, res.dek, iterations), seal)
            }
        } finally {
            res.dek.fill(0)
        }
    }

    /** Open a vault from an already-unwrapped DEK (fingerprint unlock). Takes ownership of [dek]. */
    fun openWithDek(root: File, dek: ByteArray, kind: SlotKind, seal: AtRestSeal = AtRestSeal.None): VaultSession {
        require(dek.size == 32) { "DEK must be 32 bytes" }
        return VaultSession(root, kind, dek, if (kind == SlotKind.REAL) "index.a.bin" else "index.b.bin", seal)
    }

    private fun writeSlots(root: File, real: Keyslot, decoy: Keyslot, seal: AtRestSeal) =
        writeSealed(root, "slots.bin", real.toBytes() + decoy.toBytes(), seal)

    private fun readSlots(root: File, seal: AtRestSeal): Slots {
        val b = readSealed(root, "slots.bin", seal)
        if (b.size != 2 * Keyslot.SIZE) throw FormatException("corrupt slots file")
        return Slots(Keyslot.parse(b.copyOf(Keyslot.SIZE)), Keyslot.parse(b.copyOfRange(Keyslot.SIZE, b.size)))
    }

    /** Write [bytes] through [seal], make it durable, then destroy older seal keys for [name]. */
    private fun writeSealed(root: File, name: String, bytes: ByteArray, seal: AtRestSeal) {
        val sealed = seal.seal(name, bytes)
        atomicWrite(File(root, name), sealed)
        seal.retire(name, sealed)
    }

    private fun readSealed(root: File, name: String, seal: AtRestSeal): ByteArray =
        seal.open(name, File(root, name).readBytes())

    internal fun writeIndex(root: File, name: String, dek: ByteArray, entries: List<InternalEntry>, seal: AtRestSeal) {
        val plain = ByteArrayOutputStream()
        DataOutputStream(plain).use { d ->
            d.write(INDEX_MAGIC)
            d.writeInt(INDEX_VERSION)
            d.writeInt(entries.size)
            for (e in entries) {
                d.write(e.wrappedFileKey); check(e.wrappedFileKey.size == WrappedFileKey.SIZE)
                d.writeBoolean(e.thumbWrappedKey != null)
                e.thumbWrappedKey?.let { d.write(it) }
                d.writeLong(e.size)
                d.writeLong(e.createdAt)
                d.writeUTF(e.name)
                d.writeUTF(e.mime)
            }
        }
        val pt = plain.toByteArray()
        writeSealed(root, name, BlobCipher.encryptBytes(dek, pt), seal)
        pt.fill(0)
    }

    internal fun readIndex(root: File, name: String, dek: ByteArray, seal: AtRestSeal): List<InternalEntry> {
        val pt = BlobCipher.decryptToBytes(dek, readSealed(root, name, seal))
        try {
            DataInputStream(ByteArrayInputStream(pt)).use { d ->
                val magic = ByteArray(4).also { d.readFully(it) }
                if (!magic.contentEquals(INDEX_MAGIC)) throw FormatException("bad index magic")
                if (d.readInt() != INDEX_VERSION) throw FormatException("unknown index version")
                return (0 until d.readInt()).map {
                    val wrapped = ByteArray(WrappedFileKey.SIZE).also { b -> d.readFully(b) }
                    val thumb = if (d.readBoolean()) ByteArray(WrappedFileKey.SIZE).also { b -> d.readFully(b) } else null
                    InternalEntry(wrapped, thumb, d.readLong(), d.readLong(), d.readUTF(), d.readUTF())
                }
            }
        } finally {
            pt.fill(0)
        }
    }

    /**
     * Power-loss safe replace. Without the fsyncs, ext4/f2fs may persist the rename before the
     * data, leaving a zero-length index after a sudden shutdown — which would lose every photo.
     * Order: write temp → fsync temp → atomic rename → fsync directory (persists the rename).
     */
    fun atomicWrite(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, ".${target.name}.part")
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.flush()
            out.fd.sync()
        }
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        syncDirectory(target.parentFile)
    }

    private fun syncDirectory(dir: File) {
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (e: IOException) {
            // Some filesystems/OSes don't allow fsync on a directory; the file data is already durable.
        }
    }
}

/** The new PIN is already used by the other vault (real/duress). */
class PinConflictException : Exception("PIN already in use by the other vault")

/** Public metadata for one stored item. Never carries key material or plaintext bytes. */
data class VaultEntry(
    val fileId: ByteArray,
    val name: String,
    val mime: String,
    val size: Long,
    val createdAt: Long,
    val hasThumbnail: Boolean,
)

internal class InternalEntry(
    val wrappedFileKey: ByteArray,
    val thumbWrappedKey: ByteArray?,
    val size: Long,
    val createdAt: Long,
    val name: String,
    val mime: String,
) {
    val fileId: ByteArray get() = WrappedFileKey.parse(wrappedFileKey).fileId
    fun toPublic() = VaultEntry(fileId, name, mime, size, createdAt, thumbWrappedKey != null)
}

/**
 * An unlocked vault. Holds the DEK in RAM only until [close]. Decrypts the index lazily, so a
 * tampered index surfaces on first use rather than at unlock.
 */
class VaultSession internal constructor(
    private val root: File,
    val kind: SlotKind,
    private val dek: ByteArray,
    private val indexFile: String,
    private val seal: AtRestSeal,
) : Closeable {
    private var entries: MutableList<InternalEntry>? = null
    private var closed = false

    @Synchronized
    private fun entries(): MutableList<InternalEntry> {
        check(!closed) { "session is locked" }
        return entries ?: VaultStore.readIndex(root, indexFile, dek, seal).toMutableList().also { entries = it }
    }

    /** Copy of the DEK, for wrapping under a hardware key. Caller must zero it. */
    @Synchronized
    fun dekCopy(): ByteArray {
        check(!closed) { "session is locked" }
        return dek.copyOf()
    }

    @Synchronized
    fun list(): List<VaultEntry> = entries().map { it.toPublic() }

    /** Encrypt [bytes] under a fresh per-file key, write the blob, and record it. */
    @Synchronized
    fun importFile(bytes: ByteArray, name: String, mime: String, thumbnail: ByteArray?): VaultEntry {
        val list = entries()
        val file = WrappedFileKey.newFile(dek)
        val id = file.wrapped.fileId
        writeBlob("${id.toHex()}.bin", file.fileKey, bytes)
        var thumbWrapped: ByteArray? = null
        if (thumbnail != null) {
            val t = WrappedFileKey.newFile(dek)
            writeBlob("${id.toHex()}.thumb.bin", t.fileKey, thumbnail)
            t.fileKey.fill(0)
            thumbWrapped = t.wrapped.toBytes()
        }
        file.fileKey.fill(0)
        val entry = InternalEntry(file.wrapped.toBytes(), thumbWrapped, bytes.size.toLong(), System.currentTimeMillis(), name, mime)
        list.add(entry)
        persist()
        return entry.toPublic()
    }

    @Synchronized
    fun open(fileId: ByteArray): ByteArray = readBlob(fileId, thumbnail = false)

    @Synchronized
    fun openThumbnail(fileId: ByteArray): ByteArray = readBlob(fileId, thumbnail = true)

    @Synchronized
    fun delete(fileId: ByteArray): Boolean {
        val list = entries()
        val entry = list.firstOrNull { it.fileId.contentEquals(fileId) } ?: return false
        list.remove(entry)
        persist() // drops the wrapped file key first — the blob is already unrecoverable after this
        File(root, "blobs/${fileId.toHex()}.bin").delete()
        File(root, "blobs/${fileId.toHex()}.thumb.bin").delete()
        return true
    }

    private fun readBlob(fileId: ByteArray, thumbnail: Boolean): ByteArray {
        val entry = entries().firstOrNull { it.fileId.contentEquals(fileId) }
            ?: throw FormatException("no such file")
        val wrapped = if (thumbnail) (entry.thumbWrappedKey ?: throw FormatException("no thumbnail")) else entry.wrappedFileKey
        val key = WrappedFileKey.parse(wrapped).unwrap(dek)
        try {
            val suffix = if (thumbnail) ".thumb.bin" else ".bin"
            return BlobCipher.decryptToBytes(key, File(root, "blobs/${fileId.toHex()}$suffix").readBytes())
        } finally {
            key.fill(0)
        }
    }

    private fun writeBlob(name: String, key: ByteArray, bytes: ByteArray) =
        VaultStore.atomicWrite(File(root, "blobs/$name"), BlobCipher.encryptBytes(key, bytes))

    private fun persist() = VaultStore.writeIndex(root, indexFile, dek, entries!!, seal)

    @Synchronized
    override fun close() {
        if (!closed) { dek.fill(0); entries = null; closed = true }
    }
}
