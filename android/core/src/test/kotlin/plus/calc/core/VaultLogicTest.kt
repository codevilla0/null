package plus.calc.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WrappedFileKeyTest {
    private val dek = ByteArray(32) { 9 }

    @Test fun roundTripAndBinding() {
        val id = ByteArray(16) { it.toByte() }
        val fk = ByteArray(32) { 3 }
        val w = WrappedFileKey.wrap(dek, id, fk)
        assertEquals(WrappedFileKey.SIZE, w.toBytes().size)
        assertContentEquals(id, w.fileId)
        assertContentEquals(fk, WrappedFileKey.parse(w.toBytes()).unwrap(dek))
        assertFailsWith<AuthenticationException> { w.unwrap(ByteArray(32)) }
        // fileId is AAD: moving a key row to another file id must fail
        val moved = w.toBytes().also { it[4] = (it[4] + 1).toByte() }
        assertFailsWith<AuthenticationException> { WrappedFileKey.parse(moved).unwrap(dek) }
    }

    @Test fun newFileKeysAreRandom() {
        val a = WrappedFileKey.newFile(dek)
        val b = WrappedFileKey.newFile(dek)
        assertFalse(a.wrapped.fileId.contentEquals(b.wrapped.fileId))
        assertFalse(a.fileKey.contentEquals(b.fileKey))
        assertContentEquals(a.fileKey, a.wrapped.unwrap(dek))
    }
}

class UnlockerTest {
    private val iters = 1_000
    private val realDek = ByteArray(32) { 1 }
    private val decoyDek = ByteArray(32) { 2 }
    private val real = Keyslot.create("2468".toCharArray(), realDek, iters)
    private val decoy = Keyslot.create("1357".toCharArray(), decoyDek, iters)

    @Test fun routesToRealDecoyOrNothing() {
        Unlocker.unlock("2468".toCharArray(), real, decoy)!!.let {
            assertEquals(SlotKind.REAL, it.kind); assertContentEquals(realDek, it.dek)
        }
        Unlocker.unlock("1357".toCharArray(), real, decoy)!!.let {
            assertEquals(SlotKind.DECOY, it.kind); assertContentEquals(decoyDek, it.dek)
        }
        assertNull(Unlocker.unlock("0000".toCharArray(), real, decoy))
    }

    @Test fun alwaysDerivesBothSlots() {
        var calls = 0
        Unlocker.unlock("2468".toCharArray(), real, decoy) { calls++ }
        assertEquals(2, calls)
        calls = 0
        Unlocker.unlock("9999".toCharArray(), real, decoy) { calls++ }
        assertEquals(2, calls)
    }

    @Test fun setupCreatesUnguessableDecoyWhenNoneChosen() {
        val setup = Unlocker.setup("2468".toCharArray(), decoyPin = null, iterations = iters)
        assertEquals(SlotKind.REAL, Unlocker.unlock("2468".toCharArray(), setup.real, setup.decoy)!!.kind)
        for (guess in listOf("0000", "1234", "")) {
            if (guess.isNotEmpty()) assertNull(Unlocker.unlock(guess.toCharArray(), setup.real, setup.decoy))
        }
        assertEquals(Keyslot.SIZE, setup.decoy.toBytes().size)
    }

    @Test fun setupRejectsIdenticalPins() {
        assertFailsWith<IllegalArgumentException> {
            Unlocker.setup("2468".toCharArray(), "2468".toCharArray(), iters)
        }
    }

    @Test fun setupWithDecoy() {
        val s = Unlocker.setup("2468".toCharArray(), "1357".toCharArray(), iters)
        assertEquals(SlotKind.DECOY, Unlocker.unlock("1357".toCharArray(), s.real, s.decoy)!!.kind)
        assertFalse(s.realDek.contentEquals(Unlocker.unlock("1357".toCharArray(), s.real, s.decoy)!!.dek))
    }
}

class LockoutPolicyTest {
    @Test fun backoffSchedule() {
        val p = LockoutPolicy()
        for (f in 0..4) assertEquals(0L, p.delayMillisAfter(f))
        assertEquals(30_000L, p.delayMillisAfter(5))
        assertEquals(60_000L, p.delayMillisAfter(6))
        assertEquals(300_000L, p.delayMillisAfter(7))
        assertEquals(900_000L, p.delayMillisAfter(8))
        assertEquals(3_600_000L, p.delayMillisAfter(9))
        assertEquals(3_600_000L, p.delayMillisAfter(500))
    }

    @Test fun wipeIsOptInAndNeverEarly() {
        assertFalse(LockoutPolicy().shouldWipe(1_000))
        assertFailsWith<IllegalArgumentException> { LockoutPolicy(wipeAfterFailures = 3) }
        val p = LockoutPolicy(wipeAfterFailures = 10)
        assertFalse(p.shouldWipe(9))
        assertTrue(p.shouldWipe(10))
    }
}
