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
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Stand-in for the Keystore-backed seal: one destroyable key per (file, generation). */
class FakeKeystoreSeal : AtRestSeal {
    val keys = mutableMapOf<Pair<String, Int>, ByteArray>()

    override fun seal(name: String, plain: ByteArray): ByteArray {
        val gen = (keys.keys.filter { it.first == name }.maxOfOrNull { it.second } ?: 0) + 1
        val key = randomBytes(32).also { keys[name to gen] = it }
        val nonce = randomBytes(12)
        val head = ByteArray(4).also { it.putU32(0, gen) } + nonce
        return head + Gcm.seal(key, nonce, plain, head + name.toByteArray())
    }

    override fun open(name: String, sealed: ByteArray): ByteArray {
        if (sealed.size < 16 + Gcm.TAG) throw AuthenticationException()
        val gen = sealed.getU32(0).toInt()
        val key = keys[name to gen] ?: throw AuthenticationException("seal key destroyed")
        val head = sealed.copyOf(16)
        return Gcm.open(key, sealed.copyOfRange(4, 16), sealed.copyOfRange(16, sealed.size), head + name.toByteArray())
    }

    override fun retire(name: String, sealed: ByteArray) {
        val gen = sealed.getU32(0).toInt()
        keys.keys.removeAll { it.first == name && it.second < gen }
    }
}

class AtRestSealTest {
    private lateinit var root: File
    private val iters = 1_000
    private val seal = FakeKeystoreSeal()

    @BeforeTest fun setup() { root = Files.createTempDirectory("sealed").toFile() }
    @AfterTest fun cleanup() { root.deleteRecursively() }

    private fun snapshot(name: String) = File(root, name).readBytes()

    @Test fun roundTripsThroughTheSeal() {
        VaultStore.create(root, "246810".toCharArray(), "135790".toCharArray(), iters, seal)
        val photo = Random(2).nextBytes(5000)
        val id = VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use {
            it.importFile(photo, "a.jpg", "image/jpeg", null).fileId
        }
        VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use { assertContentEquals(photo, it.open(id)) }
        assertEquals(SlotKind.DECOY, VaultStore.unlock(root, "135790".toCharArray(), seal)!!.use { it.kind })
    }

    @Test fun anIndexCopyFromBeforeADeleteIsDeadAfterIt() {
        VaultStore.create(root, "246810".toCharArray(), null, iters, seal)
        val id = VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use {
            it.importFile(Random(3).nextBytes(800), "secret.jpg", "image/jpeg", null).fileId
        }
        val leftoverOnFlash = snapshot("index.a.bin")
        VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use { it.delete(id) }

        // Forensic recovery or a rollback puts the old index back: it must not open.
        File(root, "index.a.bin").writeBytes(leftoverOnFlash)
        VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use {
            assertFailsWith<AuthenticationException> { it.list() }
        }
    }

    @Test fun anOldSlotsFileNoLongerOpensWithTheOldPin() {
        VaultStore.create(root, "246810".toCharArray(), null, iters, seal)
        val leftoverOnFlash = snapshot("slots.bin")
        VaultStore.changePin(root, "246810".toCharArray(), "97531864".toCharArray(), iters, seal)
        assertNull(VaultStore.unlock(root, "246810".toCharArray(), seal))
        assertNotNull(VaultStore.unlock(root, "97531864".toCharArray(), seal)).close()

        File(root, "slots.bin").writeBytes(leftoverOnFlash)
        assertFailsWith<AuthenticationException> { VaultStore.unlock(root, "246810".toCharArray(), seal) }
    }

    @Test fun onlyTheCurrentGenerationKeyIsKeptPerFile() {
        VaultStore.create(root, "246810".toCharArray(), null, iters, seal)
        VaultStore.unlock(root, "246810".toCharArray(), seal)!!.use { s ->
            repeat(3) { s.importFile(Random(it).nextBytes(100), "$it.jpg", "image/jpeg", null) }
        }
        assertEquals(setOf("slots.bin", "index.a.bin", "index.b.bin"), seal.keys.keys.map { it.first }.toSet())
        assertEquals(3, seal.keys.size, "one live key per sealed file")
    }

    @Test fun shortRealPinIsRejectedButShortDuressPinIsFine() {
        assertFailsWith<IllegalArgumentException> { VaultStore.create(root, "12345".toCharArray(), null, iters) }
        VaultStore.create(root, "246810".toCharArray(), "1".toCharArray(), iters)
        assertFailsWith<IllegalArgumentException> {
            VaultStore.changePin(root, "246810".toCharArray(), "123".toCharArray(), iters)
        }
    }
}
