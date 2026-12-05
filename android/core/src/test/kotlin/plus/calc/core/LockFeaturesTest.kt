package plus.calc.core

import java.io.File
import java.nio.file.Files
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PinAttemptsTest {
    private lateinit var dir: File

    @BeforeTest fun setup() { dir = Files.createTempDirectory("attempts").toFile() }
    @AfterTest fun cleanup() { dir.deleteRecursively() }

    @Test fun countsPersistAcrossInstancesAndReset() {
        val a = PinAttempts(File(dir, "attempts.bin"))
        assertEquals(0, a.failures())
        repeat(3) { a.recordFailure() }
        assertEquals(3, PinAttempts(File(dir, "attempts.bin")).failures(), "survives app restart")
        a.reset()
        assertEquals(0, PinAttempts(File(dir, "attempts.bin")).failures())
    }

    @Test fun waitStartsAfterFiveFailures() {
        val a = PinAttempts(File(dir, "attempts.bin"))
        repeat(4) { assertEquals(0L, a.recordFailure()) }
        assertEquals(30_000L, a.recordFailure())
        assertEquals(60_000L, a.recordFailure())
        assertEquals(60_000L, a.currentDelayMillis(), "reopening the app restarts the current wait in full")
    }

    @Test fun missingFileMeansZero() {
        assertEquals(0, PinAttempts(File(dir, "attempts.bin")).failures())
    }

    @Test fun corruptFileFailsClosedToLongestWait() {
        File(dir, "attempts.bin").writeBytes(byteArrayOf(1, 2))
        val a = PinAttempts(File(dir, "attempts.bin"))
        assertEquals(3_600_000L, a.currentDelayMillis(), "truncating the counter must not reset it")
    }
}

class PinGateTest {
    private lateinit var dir: File
    private var now = 1_000L

    @BeforeTest fun setup() { dir = Files.createTempDirectory("gate").toFile() }
    @AfterTest fun cleanup() { dir.deleteRecursively() }

    private fun gate() = PinGate(PinAttempts(File(dir, "attempts.bin"))) { now }

    @Test fun waitBlocksChecksUntilItExpires() {
        val g = gate()
        repeat(4) { assertTrue(g.attempt<String> { null } is PinGate.Wrong) }
        val fifth = g.attempt<String> { null }
        assertEquals(30_000L, (fifth as PinGate.Wrong).waitMillis)

        var called = false
        val blocked = g.attempt { called = true; "ok" }
        assertTrue(blocked is PinGate.MustWait)
        assertFalse(called, "the PIN must not even be checked during a wait")

        now += 30_000
        assertEquals("ok", (g.attempt { "ok" } as PinGate.Opened).value)
        assertEquals(0, PinAttempts(File(dir, "attempts.bin")).failures(), "success resets the count")
    }

    @Test fun restartingTheAppRestartsTheWaitInFull() {
        val g = gate()
        repeat(5) { g.attempt<String> { null } }
        now += 29_000
        assertEquals(1_000L, g.remainingMillis())
        assertEquals(30_000L, gate().remainingMillis(), "a fresh gate after restart waits the full time")
    }

    @Test fun failureIsRecordedBeforeTheCheckRuns() {
        val g = gate()
        assertFailsWith<IllegalStateException> { g.attempt<String> { error("app killed mid-check") } }
        assertEquals(1, PinAttempts(File(dir, "attempts.bin")).failures())
    }
}

class ChangePinAndDekTest {
    private lateinit var root: File
    private val iters = 1_000

    @BeforeTest fun setup() { root = Files.createTempDirectory("vault").toFile() }
    @AfterTest fun cleanup() { root.deleteRecursively() }

    @Test fun newPinMayNotEqualTheDuressPin() {
        VaultStore.create(root, "246810".toCharArray(), "135790".toCharArray(), iters)
        assertFailsWith<PinConflictException> {
            VaultStore.changePin(root, "246810".toCharArray(), "135790".toCharArray(), iters)
        }
        // Nothing changed: both PINs still open their own vaults.
        assertEquals(SlotKind.REAL, VaultStore.unlock(root, "246810".toCharArray())!!.use { it.kind })
        assertEquals(SlotKind.DECOY, VaultStore.unlock(root, "135790".toCharArray())!!.use { it.kind })
    }

    @Test fun wrongCurrentPinIsRejected() {
        VaultStore.create(root, "246810".toCharArray(), null, iters)
        assertFailsWith<AuthenticationException> {
            VaultStore.changePin(root, "000000".toCharArray(), "111111".toCharArray(), iters)
        }
    }

    @Test fun reopenFromDekGivesSameVault() {
        VaultStore.create(root, "246810".toCharArray(), null, iters)
        val photo = Random(1).nextBytes(3000)
        val (dek, id) = VaultStore.unlock(root, "246810".toCharArray())!!.use { s ->
            s.dekCopy() to s.importFile(photo, "a.jpg", "image/jpeg", null).fileId
        }
        VaultStore.openWithDek(root, dek.copyOf(), SlotKind.REAL).use { s ->
            assertEquals(SlotKind.REAL, s.kind)
            assertContentEquals(photo, s.open(id))
        }
        // The DEK survives a PIN change, so fingerprint unlock keeps working afterwards.
        VaultStore.changePin(root, "246810".toCharArray(), "97531864".toCharArray(), iters)
        VaultStore.openWithDek(root, dek.copyOf(), SlotKind.REAL).use { assertEquals(1, it.list().size) }
        assertNull(VaultStore.unlock(root, "246810".toCharArray()))
        assertNotNull(VaultStore.unlock(root, "97531864".toCharArray())).close()
    }

    @Test fun wrongDekCannotReadIndex() {
        VaultStore.create(root, "246810".toCharArray(), null, iters)
        VaultStore.openWithDek(root, ByteArray(32), SlotKind.REAL).use {
            assertFailsWith<AuthenticationException> { it.list() }
        }
    }
}
