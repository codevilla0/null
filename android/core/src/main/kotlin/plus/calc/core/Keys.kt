package plus.calc.core

import java.security.SecureRandom

/** PIN-protected wrap of the vault DEK. Layout: spec/CONTAINER_FORMAT.md § Keyslot. */
class Keyslot private constructor(private val bytes: ByteArray) {
    val iterations: Int get() = bytes.getU32(5).toInt()

    fun toBytes(): ByteArray = bytes.copyOf()

    /** @throws AuthenticationException on wrong PIN or tampered slot. Caller must zero the returned DEK. */
    fun unwrap(pin: CharArray): ByteArray {
        val pw = pin.toUtf8()
        if (pw.isEmpty()) throw AuthenticationException()
        val kek = Pbkdf2.hmacSha256(pw, bytes.copyOfRange(9, 25), iterations, 32)
        pw.fill(0)
        try {
            return Gcm.open(kek, bytes.copyOfRange(25, 37), bytes.copyOfRange(37, SIZE), bytes.copyOf(37))
        } finally {
            kek.fill(0)
        }
    }

    companion object {
        const val SIZE = 85
        const val DEFAULT_ITERATIONS = 250_000
        private const val MAX_ITERATIONS = 10_000_000L
        private const val KDF_PBKDF2_SHA256: Byte = 1
        private val MAGIC = "CPK1".toByteArray(Charsets.US_ASCII)

        fun create(pin: CharArray, dek: ByteArray, iterations: Int = DEFAULT_ITERATIONS, random: SecureRandom = secureRandom) =
            createWith(pin, dek, iterations, randomBytes(16, random), randomBytes(12, random))

        /** Deterministic variant for golden vectors only. */
        internal fun createWith(pin: CharArray, dek: ByteArray, iterations: Int, salt: ByteArray, nonce: ByteArray): Keyslot {
            require(pin.isNotEmpty()) { "PIN must not be empty" }
            require(dek.size == 32) { "DEK must be 32 bytes" }
            require(iterations in 1..MAX_ITERATIONS) { "bad iterations" }
            require(salt.size == 16 && nonce.size == 12)
            val header = ByteArray(37)
            MAGIC.copyInto(header)
            header[4] = KDF_PBKDF2_SHA256
            header.putU32(5, iterations)
            salt.copyInto(header, 9)
            nonce.copyInto(header, 25)
            val pw = pin.toUtf8()
            val kek = Pbkdf2.hmacSha256(pw, salt, iterations, 32)
            pw.fill(0)
            val ct = Gcm.seal(kek, nonce, dek, header)
            kek.fill(0)
            return Keyslot(header + ct)
        }

        fun parse(bytes: ByteArray): Keyslot {
            if (bytes.size != SIZE) throw FormatException("keyslot must be $SIZE bytes")
            if (!bytes.startsWith(MAGIC)) throw FormatException("bad keyslot magic")
            if (bytes[4] != KDF_PBKDF2_SHA256) throw FormatException("unknown KDF")
            if (bytes.getU32(5) !in 1..MAX_ITERATIONS) throw FormatException("iterations out of range")
            return Keyslot(bytes.copyOf())
        }
    }
}

/** A file's own key, wrapped by the DEK and bound to its fileId. Deleting this row crypto-erases the blob. */
class WrappedFileKey private constructor(private val bytes: ByteArray) {
    val fileId: ByteArray get() = bytes.copyOfRange(4, 20)

    fun toBytes(): ByteArray = bytes.copyOf()

    fun unwrap(dek: ByteArray): ByteArray =
        Gcm.open(dek, bytes.copyOfRange(20, 32), bytes.copyOfRange(32, SIZE), bytes.copyOf(32))

    class NewFile(val wrapped: WrappedFileKey, val fileKey: ByteArray)

    companion object {
        const val SIZE = 80
        private val MAGIC = "CPF1".toByteArray(Charsets.US_ASCII)

        /** Fresh random fileId + fileKey. Caller must zero [NewFile.fileKey] after encrypting. */
        fun newFile(dek: ByteArray, random: SecureRandom = secureRandom): NewFile {
            val fk = randomBytes(32, random)
            return NewFile(wrap(dek, randomBytes(16, random), fk, random), fk)
        }

        fun wrap(dek: ByteArray, fileId: ByteArray, fileKey: ByteArray, random: SecureRandom = secureRandom) =
            wrapWith(dek, fileId, fileKey, randomBytes(12, random))

        internal fun wrapWith(dek: ByteArray, fileId: ByteArray, fileKey: ByteArray, nonce: ByteArray): WrappedFileKey {
            require(fileId.size == 16 && fileKey.size == 32)
            val header = ByteArray(32)
            MAGIC.copyInto(header)
            fileId.copyInto(header, 4)
            nonce.copyInto(header, 20)
            return WrappedFileKey(header + Gcm.seal(dek, nonce, fileKey, header))
        }

        fun parse(bytes: ByteArray): WrappedFileKey {
            if (bytes.size != SIZE) throw FormatException("wrapped file key must be $SIZE bytes")
            if (!bytes.startsWith(MAGIC)) throw FormatException("bad file key magic")
            return WrappedFileKey(bytes.copyOf())
        }
    }
}

enum class SlotKind { REAL, DECOY }

class UnlockResult(val kind: SlotKind, val dek: ByteArray)

class VaultSetup(val real: Keyslot, val decoy: Keyslot, val realDek: ByteArray, val decoyDek: ByteArray)

object Unlocker {
    /**
     * Tries the PIN against both slots, always deriving twice so timing does not reveal
     * whether the real slot, the decoy slot, or neither matched.
     */
    fun unlock(pin: CharArray, real: Keyslot, decoy: Keyslot, onDerive: () -> Unit = {}): UnlockResult? {
        val r = attempt(pin, real, onDerive)
        val d = attempt(pin, decoy, onDerive)
        return when {
            r != null -> { d?.fill(0); UnlockResult(SlotKind.REAL, r) }
            d != null -> UnlockResult(SlotKind.DECOY, d)
            else -> null
        }
    }

    /**
     * Creates both keyslots. With no decoy PIN, the decoy slot is sealed under a random
     * 32-digit PIN that is discarded, so the on-disk layout is identical either way.
     */
    fun setup(realPin: CharArray, decoyPin: CharArray?, iterations: Int = Keyslot.DEFAULT_ITERATIONS): VaultSetup {
        require(decoyPin == null || !realPin.contentEquals(decoyPin)) { "decoy PIN must differ from real PIN" }
        val throwaway = decoyPin ?: CharArray(32) { ('0' + secureRandom.nextInt(10)) }
        val realDek = randomBytes(32)
        val decoyDek = randomBytes(32)
        try {
            return VaultSetup(
                Keyslot.create(realPin, realDek, iterations),
                Keyslot.create(throwaway, decoyDek, iterations),
                realDek,
                decoyDek,
            )
        } finally {
            if (decoyPin == null) throwaway.fill('0')
        }
    }

    private fun attempt(pin: CharArray, slot: Keyslot, onDerive: () -> Unit): ByteArray? {
        onDerive()
        return try { slot.unwrap(pin) } catch (e: AuthenticationException) { null }
    }
}

/** Failed-PIN backoff. Wipe is opt-in and never before 10 failures (PRD's "3 → wipe" loses real data). */
class LockoutPolicy(val wipeAfterFailures: Int? = null) {
    init {
        require(wipeAfterFailures == null || wipeAfterFailures >= 10) { "wipe threshold must be >= 10" }
    }

    fun delayMillisAfter(failures: Int): Long = when {
        failures < 5 -> 0L
        failures == 5 -> 30_000L
        failures == 6 -> 60_000L
        failures == 7 -> 300_000L
        failures == 8 -> 900_000L
        else -> 3_600_000L
    }

    fun shouldWipe(failures: Int) = wipeAfterFailures != null && failures >= wipeAfterFailures
}
