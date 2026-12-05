package plus.calc.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class KeyslotTest {
    private val dek = ByteArray(32) { it.toByte() }
    private val iters = 1_000 // fast for tests; production default asserted separately

    @Test fun roundTrip() {
        val slot = Keyslot.create("482916".toCharArray(), dek, iters)
        assertEquals(Keyslot.SIZE, slot.toBytes().size)
        assertContentEquals(dek, Keyslot.parse(slot.toBytes()).unwrap("482916".toCharArray()))
    }

    @Test fun wrongPinFails() {
        val slot = Keyslot.create("482916".toCharArray(), dek, iters)
        assertFailsWith<AuthenticationException> { slot.unwrap("482917".toCharArray()) }
        assertFailsWith<AuthenticationException> { slot.unwrap("0000".toCharArray()) }
    }

    @Test fun everyByteIsAuthenticated() {
        val bytes = Keyslot.create("1234".toCharArray(), dek, iters).toBytes()
        for (i in bytes.indices) {
            val t = bytes.copyOf().also { it[i] = (it[i].toInt() xor 0x01).toByte() }
            assertFailsWith<Exception>("byte $i") { Keyslot.parse(t).unwrap("1234".toCharArray()) }
        }
    }

    @Test fun saltAndNonceAreFresh() {
        val a = Keyslot.create("1234".toCharArray(), dek, iters).toBytes()
        val b = Keyslot.create("1234".toCharArray(), dek, iters).toBytes()
        assertFalse(a.contentEquals(b))
    }

    @Test fun parseRejectsMalformed() {
        val good = Keyslot.create("1234".toCharArray(), dek, iters).toBytes()
        assertFailsWith<FormatException> { Keyslot.parse(good.copyOf(84)) }
        assertFailsWith<FormatException> { Keyslot.parse(good.copyOf().also { it[0] = 'X'.code.toByte() }) }
        assertFailsWith<FormatException> { Keyslot.parse(good.copyOf().also { it[4] = 2 }) }
        // iterations = 0 and > 10M are rejected before any KDF work (DoS guard)
        assertFailsWith<FormatException> { Keyslot.parse(good.copyOf().also { it.putU32(5, 0) }) }
        assertFailsWith<FormatException> { Keyslot.parse(good.copyOf().also { it.putU32(5, 10_000_001) }) }
    }

    @Test fun productionDefaultIterations() {
        assertEquals(250_000, Keyslot.DEFAULT_ITERATIONS)
        assertFailsWith<IllegalArgumentException> { Keyslot.create("1".toCharArray(), ByteArray(31), iters) }
        assertFailsWith<IllegalArgumentException> { Keyslot.create(CharArray(0), dek, iters) }
    }
}
