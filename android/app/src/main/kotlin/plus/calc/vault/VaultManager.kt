package plus.calc.vault

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.io.File
import plus.calc.core.AtRestSeal
import plus.calc.core.PinAttempts
import plus.calc.core.PinGate
import plus.calc.core.SlotKind
import plus.calc.core.VaultEntry
import plus.calc.core.VaultSession
import plus.calc.core.VaultStore
import plus.calc.vault.crypto.HardwareAtRestSeal
import plus.calc.vault.crypto.HardwarePinKey

/**
 * Process-wide holder of the single unlocked [VaultSession]. The session (and thus the DEK) is
 * dropped on [lock], which the app calls from `onStop` so backgrounding the app wipes the key.
 *
 * All file bytes move through memory only: camera -> encrypt -> blob, and blob -> decrypt ->
 * Bitmap. No decrypted copy is ever written to disk or a cache.
 */
object VaultManager {
    private const val THUMB_MAX = 320
    private const val THUMB_QUALITY = 80

    @Volatile private var session: VaultSession? = null

    /**
     * Bumped by every [lock]. An unlock remembers the value it started with and only installs its
     * session if no lock happened while the PIN was being checked (~1 s). Without this, sending the
     * app to the background mid-check left it unlocked in the background.
     */
    private var lockEpoch = 0L
    private val sessionLock = Any()

    val isUnlocked: Boolean get() = session != null
    val kind: SlotKind? get() = session?.kind

    private var gate: PinGate? = null
    private var gateRoot: File? = null

    fun vaultExists(root: File): Boolean = File(root, "slots.bin").exists()

    /**
     * New vaults always bind both PINs (real and duress) to a fresh hardware key, and seal
     * `slots.bin` / the indexes under rotating hardware keys (see [HardwareAtRestSeal]).
     */
    fun create(root: File, pin: CharArray, decoyPin: CharArray?) {
        // Checked on the raw PIN: the core only ever sees the 64-char hardened value.
        require(pin.size >= VaultStore.MIN_PIN_LENGTH) { "PIN too short" }
        val pinKey = pinKey(root).apply { createFresh() }
        val seal = HardwareAtRestSeal(root.name).apply { destroyAll() }
        val real = pinKey.harden(pin)
        val decoy = decoyPin?.let(pinKey::harden)
        try {
            // Marker first: if create() is interrupted, there is no vault yet and setup simply reruns.
            root.parentFile.mkdirs()
            VaultStore.atomicWrite(markerFile(root), ByteArray(0))
            VaultStore.create(root, real, decoy, seal = seal)
            PinAttempts(attemptsFile(root)).reset()
        } finally {
            real.fill('0')
            decoy?.fill('0')
            pin.fill('0')
            decoyPin?.fill('0')
        }
    }

    sealed interface UnlockOutcome {
        data object Opened : UnlockOutcome
        data class Wrong(val waitMillis: Long) : UnlockOutcome
        data class MustWait(val remainingMillis: Long) : UnlockOutcome
        /** The PIN was right, but the app was locked (backgrounded) while it was being checked. */
        data object Cancelled : UnlockOutcome
    }

    /** Every PIN check goes through the lockout gate. Zeroes [pin]. */
    fun unlock(root: File, pin: CharArray): UnlockOutcome {
        lock()
        val startEpoch = synchronized(sessionLock) { lockEpoch }
        try {
            val outcome = gate(root).attempt {
                val p = corePin(root, pin)
                try { VaultStore.unlock(root, p, atRestSeal(root)) } finally { p.fill('0') }
            }
            return when (val r = outcome) {
                is PinGate.Opened -> synchronized(sessionLock) {
                    if (lockEpoch == startEpoch) {
                        session = r.value
                        UnlockOutcome.Opened
                    } else {
                        r.value.close() // zeroes the DEK
                        UnlockOutcome.Cancelled
                    }
                }
                is PinGate.Wrong -> UnlockOutcome.Wrong(r.waitMillis)
                is PinGate.MustWait -> UnlockOutcome.MustWait(r.remainingMillis)
            }
        } finally {
            pin.fill('0')
        }
    }

    /** How long until the next PIN may be tried. Cheap; safe on the main thread. */
    fun remainingWaitMillis(root: File): Long = gate(root).remainingMillis()

    @Synchronized
    private fun gate(root: File): PinGate {
        gate?.let { if (gateRoot == root) return it }
        return PinGate(PinAttempts(attemptsFile(root)), SystemClock::elapsedRealtime).also { gate = it; gateRoot = root }
    }

    // Per-vault names, beside the vault dir (VaultStore.create needs that dir empty). Per-vault so
    // a second vault dir, e.g. the on-device test's, can never touch the real vault's key or count.
    private fun attemptsFile(root: File) = File(root.parentFile, "${root.name}.pin_attempts.bin")

    /** Present when this vault uses the hardware PIN key and seal. Absent = legacy vault (raw PIN). */
    private fun markerFile(root: File) = File(root.parentFile, "${root.name}.hw.v1")
    private fun pinKey(root: File) = HardwarePinKey("vault.pin.hmac.v1.${root.name}")

    private fun atRestSeal(root: File): AtRestSeal =
        if (markerFile(root).exists()) HardwareAtRestSeal(root.name) else AtRestSeal.None

    /** The value the core sees as "the PIN": hardware-bound for new vaults, raw for legacy ones. */
    private fun corePin(root: File, pin: CharArray): CharArray =
        if (markerFile(root).exists()) pinKey(root).harden(pin) else pin.copyOf()

    fun lock() = synchronized(sessionLock) {
        lockEpoch++
        session?.close()
        session = null
    }

    fun list(): List<VaultEntry> = require().list()

    fun open(fileId: ByteArray): ByteArray = require().open(fileId)

    fun openThumbnail(fileId: ByteArray): ByteArray = require().openThumbnail(fileId)

    fun delete(fileId: ByteArray): Boolean = require().delete(fileId)

    /**
     * Encrypt a freshly captured photo. [jpeg] came from the in-app camera in memory; we rotate
     * it upright, build a small thumbnail, store both encrypted, then zero the plaintext buffers.
     */
    fun importPhoto(jpeg: ByteArray, rotationDegrees: Int, name: String): VaultEntry {
        val upright = if (rotationDegrees == 0) jpeg else reencodeRotated(jpeg, rotationDegrees)
        val thumb = makeThumbnail(upright)
        try {
            return require().importFile(upright, name, "image/jpeg", thumb)
        } finally {
            upright.fill(0)
            thumb?.fill(0)
            if (upright !== jpeg) jpeg.fill(0)
        }
    }

    /** Import an existing image the user picked to move into the vault (original deleted by caller). */
    fun importBytes(bytes: ByteArray, name: String, mime: String): VaultEntry {
        val thumb = if (mime.startsWith("image/")) makeThumbnail(bytes) else null
        try {
            return require().importFile(bytes, name, mime, thumb)
        } finally {
            thumb?.fill(0)
        }
    }

    private fun require(): VaultSession = session ?: error("vault is locked")

    private fun makeThumbnail(jpeg: ByteArray): ByteArray? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size, bounds)
        if (bounds.outWidth <= 0) return null
        val sample = BitmapFactory.Options().apply {
            inSampleSize = sampleSizeFor(bounds.outWidth, bounds.outHeight, THUMB_MAX)
        }
        val decoded = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size, sample) ?: return null
        val scaled = scaleWithin(decoded, THUMB_MAX)
        return ByteArrayOutputStream().use { out ->
            scaled.compress(Bitmap.CompressFormat.JPEG, THUMB_QUALITY, out)
            if (scaled !== decoded) scaled.recycle()
            decoded.recycle()
            out.toByteArray()
        }
    }

    private fun reencodeRotated(jpeg: ByteArray, degrees: Int): ByteArray {
        val src = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size) ?: return jpeg
        val rotated = Bitmap.createBitmap(src, 0, 0, src.width, src.height,
            Matrix().apply { postRotate(degrees.toFloat()) }, true)
        return ByteArrayOutputStream().use { out ->
            rotated.compress(Bitmap.CompressFormat.JPEG, 95, out)
            if (rotated !== src) rotated.recycle()
            src.recycle()
            out.toByteArray()
        }
    }

    private fun scaleWithin(src: Bitmap, max: Int): Bitmap {
        val longest = maxOf(src.width, src.height)
        if (longest <= max) return src
        val ratio = max.toFloat() / longest
        return Bitmap.createScaledBitmap(src, (src.width * ratio).toInt(), (src.height * ratio).toInt(), true)
    }

    private fun sampleSizeFor(w: Int, h: Int, target: Int): Int {
        var sample = 1
        var longest = maxOf(w, h)
        while (longest / 2 >= target) { longest /= 2; sample *= 2 }
        return sample
    }
}
