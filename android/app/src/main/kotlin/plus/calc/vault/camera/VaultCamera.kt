package plus.calc.vault.camera

import android.content.Context
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleOwner
import java.nio.ByteBuffer

/**
 * In-app camera. The whole point: a captured photo is delivered to our callback as bytes in
 * memory and handed straight to the encrypted vault. It is NEVER written to a file, NEVER
 * registered with MediaStore, and NEVER lands in DCIM — so it cannot appear in the system
 * Gallery, Google Photos, or any other app's picker.
 *
 * This is why we use `takePicture(executor, OnImageCapturedCallback)` (the in-memory overload)
 * and deliberately NOT `takePicture(OutputFileOptions, ...)`, which would write to disk/MediaStore.
 */
class VaultCamera(
    private val context: Context,
    private val lifecycleOwner: LifecycleOwner,
) {
    private var provider: ProcessCameraProvider? = null
    private var imageCapture: ImageCapture? = null
    private var lensFacing = CameraSelector.LENS_FACING_BACK

    /** Bind preview + capture. Call from the main thread after permission is granted. */
    fun start(previewView: PreviewView, onReady: () -> Unit = {}) {
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            val cameraProvider = future.get().also { provider = it }
            val preview = Preview.Builder().build()
                .also { it.setSurfaceProvider(previewView.surfaceProvider) }
            // Max-quality, latency-tolerant capture; JPEG bytes arrive in memory.
            imageCapture = ImageCapture.Builder()
                .setCaptureMode(ImageCapture.CAPTURE_MODE_MAXIMIZE_QUALITY)
                .setJpegQuality(95)
                .build()
            cameraProvider.unbindAll()
            cameraProvider.bindToLifecycle(
                lifecycleOwner,
                CameraSelector.Builder().requireLensFacing(lensFacing).build(),
                preview,
                imageCapture,
            )
            onReady()
        }, ContextCompat.getMainExecutor(context))
    }

    fun switchLens(previewView: PreviewView) {
        lensFacing = if (lensFacing == CameraSelector.LENS_FACING_BACK)
            CameraSelector.LENS_FACING_FRONT else CameraSelector.LENS_FACING_BACK
        start(previewView)
    }

    /**
     * Capture one photo. [onPhoto] receives JPEG bytes + rotation degrees in memory on the main
     * thread. The caller encrypts them immediately; nothing here touches the filesystem.
     */
    fun capture(onPhoto: (jpeg: ByteArray, rotationDegrees: Int) -> Unit, onFailure: (Exception) -> Unit) {
        val capture = imageCapture ?: return onFailure(IllegalStateException("camera not ready"))
        capture.takePicture(
            ContextCompat.getMainExecutor(context),
            object : ImageCapture.OnImageCapturedCallback() {
                override fun onCaptureSuccess(image: ImageProxy) {
                    // Read rotation before use{} closes the proxy, then copy bytes out of its buffer.
                    val rotation = image.imageInfo.rotationDegrees
                    val jpeg = image.use { it.toJpegBytes() }
                    onPhoto(jpeg, rotation)
                }

                // Distinct name so this calls the caller's lambda, not itself.
                override fun onError(exc: ImageCaptureException) = onFailure(exc)
            },
        )
    }

    fun stop() {
        provider?.unbindAll()
        provider = null
        imageCapture = null
    }

    private fun ImageProxy.toJpegBytes(): ByteArray {
        // ImageCapture with default output produces a single JPEG plane.
        val buffer: ByteBuffer = planes[0].buffer
        return ByteArray(buffer.remaining()).also { buffer.get(it) }
    }
}
