package plus.calc.core

import java.io.File

/**
 * Persistent wrong-PIN counter. Survives app restarts so closing the app doesn't reset it.
 * The wait itself is enforced by [PinGate] with a monotonic clock; on every app start the
 * current wait restarts in full, so changing the phone's date can't skip it.
 */
class PinAttempts(private val file: File, private val policy: LockoutPolicy = LockoutPolicy()) {

    /**
     * Missing file means no failures yet. A file that exists but can't be read or has the wrong
     * size fails closed (longest wait), so corrupting or truncating it can't reset the count.
     */
    fun failures(): Int {
        if (!file.exists()) return 0
        return try {
            val b = file.readBytes()
            if (b.size == 4) b.getU32(0).coerceAtMost(Int.MAX_VALUE.toLong()).toInt() else CORRUPT
        } catch (e: Exception) {
            CORRUPT
        }
    }

    /** Records a failure and returns how long the user must now wait (0 if no wait). */
    fun recordFailure(): Long {
        val n = failures().let { if (it == Int.MAX_VALUE) it else it + 1 }
        VaultStore.atomicWrite(file, ByteArray(4).also { it.putU32(0, n) })
        return policy.delayMillisAfter(n)
    }

    fun currentDelayMillis(): Long = policy.delayMillisAfter(failures())

    fun reset() {
        if (file.exists()) VaultStore.atomicWrite(file, ByteArray(4))
    }

    private companion object {
        /** Treated as "many failures": lands on the policy's longest wait. */
        const val CORRUPT = 9
    }
}

/**
 * Enforces [LockoutPolicy] around every PIN check. All unlock paths must go through [attempt].
 *
 * - The failure is recorded *before* the PIN is checked, so killing the app mid-check can't
 *   dodge the count; a correct PIN then resets it.
 * - Waits are measured with [clock], which must be monotonic (Android: `SystemClock.elapsedRealtime`).
 *   A new gate (app restart, reboot) starts the current wait over in full.
 * - Attempts are serialised, so two concurrent checks can't both slip past one wait.
 */
class PinGate(private val attempts: PinAttempts, private val clock: () -> Long) {
    private val lock = Any()
    @Volatile private var waitUntil: Long = clock() + attempts.currentDelayMillis()

    sealed interface Outcome<out T>
    class Opened<T>(val value: T) : Outcome<T>
    class Wrong(val waitMillis: Long) : Outcome<Nothing>
    class MustWait(val remainingMillis: Long) : Outcome<Nothing>

    /** Safe to call from the UI thread; never blocks on a running check. */
    fun remainingMillis(): Long = (waitUntil - clock()).coerceAtLeast(0)

    /** [check] returns non-null on a correct PIN. It is not called while a wait is running. */
    fun <T : Any> attempt(check: () -> T?): Outcome<T> = synchronized(lock) {
        val remaining = remainingMillis()
        if (remaining > 0) return MustWait(remaining)
        val wait = attempts.recordFailure()
        val result = check()
        if (result != null) {
            attempts.reset()
            waitUntil = 0
            return Opened(result)
        }
        waitUntil = clock() + wait
        Wrong(wait)
    }
}
