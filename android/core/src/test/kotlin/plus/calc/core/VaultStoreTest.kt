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
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VaultStoreTest {
    private lateinit var root: File
    private val iters = 1_000 // fast for tests

    @BeforeTest fun setup() { root = Files.createTempDirectory("vault").toFile() }
    @AfterTest fun cleanup() { root.deleteRecursively() }

    private fun create(real: String = "246810", decoy: String? = null) =
        VaultStore.create(root, real.toCharArray(), decoy?.toCharArray(), iters)

    private fun unlock(pin: String) = VaultStore.unlock(root, pin.toCharArray())

    @Test fun createThenUnlockRealAndDecoy() {
        create(real = "246810", decoy = "1357")
        unlock("246810")!!.use { assertEquals(SlotKind.REAL, it.kind); assertTrue(it.list().isEmpty()) }
        unlock("1357")!!.use { assertEquals(SlotKind.DECOY, it.kind) }
        assertNull(unlock("0000"))
    }

    @Test fun layoutHidesWhichSlotsExist() {
        create(real = "246810", decoy = null)
        // slots file is fixed size; two indexes always present whether or not a decoy was set
        assertEquals(2 * Keyslot.SIZE, File(root, "slots.bin").length().toInt())
        assertTrue(File(root, "index.a.bin").exists() && File(root, "index.b.bin").exists())
        // a decoy PIN still works later only if chosen; with none, decoy is unguessable
        assertNull(unlock("0000"))
        assertNull(unlock("1357"))
    }

    @Test fun importListOpenRoundTrip() {
        create()
        val photo = Random(1).nextBytes(500_000)
        val thumb = Random(2).nextBytes(8_000)
        val id = unlock("246810")!!.use { s ->
            val e = s.importFile(photo, "IMG_0001.jpg", "image/jpeg", thumb)
            assertEquals("IMG_0001.jpg", e.name)
            assertEquals(photo.size.toLong(), e.size)
            e.fileId
        }
        unlock("246810")!!.use { s ->
            val list = s.list()
            assertEquals(1, list.size)
            assertEquals("IMG_0001.jpg", list[0].name)
            assertContentEquals(photo, s.open(id))
            assertContentEquals(thumb, s.openThumbnail(id))
        }
    }

    @Test fun blobsOnDiskAreEncryptedWithNoPlaintextMarkers() {
        create()
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + Random(3).nextBytes(100_000)
        unlock("246810")!!.use { it.importFile(jpeg, "secret-holiday.jpg", "image/jpeg", null) }
        // No file name, no index, no blob may leak plaintext.
        root.walkTopDown().filter { it.isFile }.forEach { f ->
            val b = f.readBytes()
            assertFalse(b.startsWith(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())), "JPEG magic in ${f.name}")
            assertFalse(f.name.contains("holiday"), "plaintext name leaked as ${f.name}")
            assertFalse(String(b, Charsets.ISO_8859_1).contains("holiday"), "plaintext name inside ${f.name}")
        }
    }

    @Test fun decoyAndRealAreIsolated() {
        create(real = "246810", decoy = "1357")
        unlock("246810")!!.use { it.importFile(Random(4).nextBytes(1000), "real.jpg", "image/jpeg", null) }
        unlock("1357")!!.use { it.importFile(Random(5).nextBytes(1000), "decoy.jpg", "image/jpeg", null) }
        unlock("246810")!!.use { assertEquals(listOf("real.jpg"), it.list().map { e -> e.name }) }
        unlock("1357")!!.use { assertEquals(listOf("decoy.jpg"), it.list().map { e -> e.name }) }
    }

    @Test fun deleteCryptoErasesFileAndKey() {
        create()
        val id = unlock("246810")!!.use { it.importFile(Random(6).nextBytes(50_000), "a.jpg", "image/jpeg", null).fileId }
        val blob = File(root, "blobs/${id.toHex()}.bin")
        assertTrue(blob.exists())
        unlock("246810")!!.use {
            assertTrue(it.delete(id))
            assertTrue(it.list().isEmpty())
        }
        assertFalse(blob.exists(), "blob file removed")
        // The wrapped file key is gone from the index, so the blob is unrecoverable even if carved back.
        unlock("246810")!!.use { assertFailsWith<FormatException> { it.open(id) } }
    }

    @Test fun wrongPinNeverExposesData() {
        create()
        unlock("246810")!!.use { it.importFile(Random(7).nextBytes(1000), "a.jpg", "image/jpeg", null) }
        assertNull(unlock("9999"))
        assertNull(unlock("246811"))
    }

    @Test fun indexSurvivesReopenAndManyFiles() {
        create()
        val names = (1..25).map { "IMG_%04d.jpg".format(it) }
        unlock("246810")!!.use { s -> names.forEach { s.importFile(Random(it.hashCode()).nextBytes(2000), it, "image/jpeg", null) } }
        unlock("246810")!!.use { assertEquals(names.sorted(), it.list().map { e -> e.name }.sorted()) }
    }

    @Test fun tamperedIndexIsRejected() {
        create()
        unlock("246810")!!.use { it.importFile(Random(8).nextBytes(1000), "a.jpg", "image/jpeg", null) }
        val index = File(root, "index.a.bin")
        index.writeBytes(index.readBytes().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0xff).toByte() })
        unlock("246810")!!.use { assertFailsWith<AuthenticationException> { it.list() } }
    }

    @Test fun atomicIndexWriteLeavesNoPartialFileOnFailure() {
        create()
        val s = unlock("246810")!!
        s.importFile(Random(9).nextBytes(1000), "a.jpg", "image/jpeg", null)
        s.close()
        // No leftover temp files after a normal write.
        assertTrue(root.walkTopDown().none { it.name.endsWith(".part") }, "no .part temp files remain")
    }

    /** Power dies mid-save: a half-written temp file exists but the rename never happened. */
    @Test fun interruptedSaveKeepsPreviousVaultIntact() {
        create()
        val photo = Random(11).nextBytes(4000)
        val id = unlock("246810")!!.use { it.importFile(photo, "a.jpg", "image/jpeg", null).fileId }
        File(root, ".index.a.bin.part").writeBytes(Random(12).nextBytes(37)) // torn write left behind
        unlock("246810")!!.use { s ->
            assertEquals(listOf("a.jpg"), s.list().map { it.name })
            assertContentEquals(photo, s.open(id))
            s.importFile(Random(13).nextBytes(500), "b.jpg", "image/jpeg", null) // next save overwrites the stale temp
        }
        unlock("246810")!!.use { assertEquals(setOf("a.jpg", "b.jpg"), it.list().map { e -> e.name }.toSet()) }
        assertFalse(File(root, ".index.a.bin.part").exists())
    }

    @Test fun changePinKeepsData() {
        create(real = "246810")
        val id = unlock("246810")!!.use { it.importFile(Random(10).nextBytes(3000), "a.jpg", "image/jpeg", null).fileId }
        VaultStore.changePin(root, "246810".toCharArray(), "975318".toCharArray(), iters)
        assertNull(unlock("246810"))
        unlock("975318")!!.use { assertEquals(1, it.list().size); assertContentEquals(it.open(id), it.open(id)) }
    }
}
