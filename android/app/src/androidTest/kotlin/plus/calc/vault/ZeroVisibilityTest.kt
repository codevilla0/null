package plus.calc.vault

import android.content.ContentUris
import android.provider.MediaStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * On-device acceptance tests for the headline promise (PRD Step 24 / test-strategy T-CAM, T-LEAK).
 * Run with:  ./gradlew :app:connectedAndroidTest   (needs a device/emulator, online SDK).
 */
@RunWith(AndroidJUnit4::class)
class ZeroVisibilityTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var root: File

    @Before fun setup() {
        root = File(context.filesDir, "vaulttest").apply { deleteRecursively() }
    }

    @After fun cleanup() {
        VaultManager.lock()
        root.deleteRecursively()
    }

    /** T-CAM-1 / T-CAM-2: importing a photo adds nothing to MediaStore and writes no plaintext JPEG. */
    @Test fun importedPhotoNeverTouchesMediaStoreOrDisk() {
        val before = countAppImagesInMediaStore()
        // Through VaultManager, so the real hardware PIN key + at-rest seal are exercised. The test
        // vault has its own per-vault key names, so it never touches a real vault on the device.
        VaultManager.create(root, "123456".toCharArray(), null)
        assertEquals(VaultManager.UnlockOutcome.Opened, VaultManager.unlock(root, "123456".toCharArray()))
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(200_000) { it.toByte() }
        VaultManager.importBytes(jpeg, "IMG_test.jpg", "image/jpeg")

        assertEquals("MediaStore image count must not change", before, countAppImagesInMediaStore())

        // No decodable JPEG header anywhere under the app's private storage.
        val jpegMagic = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())
        context.filesDir.walkTopDown().filter { it.isFile }.forEach { f ->
            val head = f.inputStream().use { it.readNBytes(3) }
            assertFalse("plaintext JPEG at ${f.absolutePath}", head.contentEquals(jpegMagic))
            assertFalse("plaintext name leak", f.name.contains("IMG_test"))
        }
        // Nothing in the external MediaStore picker and no DCIM writes (we never requested those perms).
        assertTrue(context.cacheDir.walkTopDown().none {
            it.isFile && it.inputStream().use { s -> s.readNBytes(3).contentEquals(jpegMagic) }
        })
    }

    private fun countAppImagesInMediaStore(): Int {
        val uri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        return context.contentResolver.query(uri, arrayOf(MediaStore.Images.Media._ID), null, null, null)
            ?.use { it.count } ?: 0
    }
}
