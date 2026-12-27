package io.ashgate.android

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Range
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.widget.ImageButton
import android.widget.TextView
import android.widget.Toast
import com.google.zxing.qrcode.QRCodeReader
import kotlin.concurrent.thread

/**
 * Scans a profile QR with the back camera (Camera2, no libraries besides the zxing decoder) or
 * from a picture in the gallery. Every failure of the camera (no hardware, no permission, open
 * error) only shows a message: the gallery stays usable and the screen never crashes.
 */
class QrScanActivity : Activity() {
    companion object {
        const val EXTRA_IMPORTED_NAME = "imported_name"
        const val EXTRA_IMPORTED_COUNT = "imported_count"
        private const val REQ_CAMERA = 41
        private const val REQ_PICK = 42
        private const val STATE_ASKED = "asked"
        private const val MAX_ANALYSIS_W = 960
        private const val MAX_ANALYSIS_H = 720
        private const val MAX_PREVIEW_W = 1920
        private const val MAX_IMAGE_SIDE = 1600
        private const val ABSENT_FRAMES = 4
        /** Минимальный интервал между декодированиями кадров камеры (~8 fps вместо 30 fps). */
        private const val ANALYZE_INTERVAL_MS = 120L
        private const val INVERT_EVERY_N = 6
    }

    private lateinit var preview: TextureView
    private lateinit var hint: TextView
    private lateinit var errorView: TextView
    private lateinit var status: View
    private lateinit var statusText: TextView
    private lateinit var grant: TextView
    private lateinit var torch: ImageButton

    // Camera ownership and import decisions stay on the main looper.
    private val callbacks = Handler(Looper.getMainLooper())
    @Volatile private var cameraGen = 0L
    @Volatile private var closed = false
    private var camThread: HandlerThread? = null
    private var handler: Handler? = null
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var previewSurface: Surface? = null
    private var request: CaptureRequest.Builder? = null
    private var openingGen: Long? = null
    private var torchOn = false
    private var previewSize = android.util.Size(0, 0)
    private var sensorOrientation = 90

    private var importing = false
    @Volatile private var failedPayload: String? = null
    private var absentFrames = 0

    // Confined to one ImageReader's handler, even while an old decode drains.
    private class Decoder {
        var yBuf = ByteArray(0)
        var packedBuf = ByteArray(0)
        val qrReader = QRCodeReader()
        var lastAnalyzeMs = 0L
        var frameCount = 0
    }

    private var resumed = false
    private var asked = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Не блокируем UI-поток на Keystore при холодном восстановлении Activity.
        if (!Store.isOpen) {
            thread {
                if (!Store.usable(this)) {
                    runOnUiThread { if (!isFinishing && !isDestroyed) finish() }
                }
            }
        }
        setContentView(R.layout.activity_qr_scan)
        asked = savedInstanceState?.getBoolean(STATE_ASKED) ?: false
        preview = findViewById(R.id.preview)
        hint = findViewById(R.id.scan_hint)
        errorView = findViewById(R.id.scan_error)
        status = findViewById(R.id.scan_status)
        statusText = findViewById(R.id.scan_status_text)
        grant = findViewById(R.id.grant_camera)
        torch = findViewById(R.id.torch)
        Fonts.set(Fonts.extrabold(this), findViewById<TextView>(R.id.scan_title))
        Fonts.set(Fonts.medium(this), hint, errorView, statusText)
        Fonts.set(Fonts.bold(this), grant)
        hint.setText(R.string.qr_scan_hint)
        findViewById<View>(R.id.back).onClick {
            AppLog.d(LogComponent.UI, LogEvents.UI_BUTTON_CLICK, "button clicked", mapOf("button" to "back"))
            finish()
        }
        findViewById<View>(R.id.pick_gallery).onClick {
            AppLog.d(LogComponent.UI, LogEvents.UI_BUTTON_CLICK, "button clicked", mapOf("button" to "pick_gallery"))
            pickImage()
        }
        grant.onClick {
            AppLog.d(LogComponent.UI, LogEvents.UI_BUTTON_CLICK, "button clicked", mapOf("button" to "grant_camera"))
            grantCamera()
        }
        torch.visibility = View.GONE
        torch.onClick { toggleTorch() }
        val retry = View.OnClickListener {
            failedPayload = null
            absentFrames = 0
            errorView.visibility = View.GONE
        }
        preview.setOnClickListener(retry)
        errorView.setOnClickListener(retry)

        preview.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                if (resumed) startCamera()
            }

            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = configureTransform()

            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                stopCamera()
                return true
            }

            override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_ASKED, asked)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        if (!::preview.isInitialized || importing) return
        try {
            if (!packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
                showStatus(R.string.qr_camera_unavailable, false)
            } else if (hasPermission()) {
                status.visibility = View.GONE
                if (preview.isAvailable) startCamera()
            } else if (!asked) {
                asked = true
                AppLog.i(
                    LogComponent.DIAG,
                    LogEvents.SYS_PERMISSION_REQUEST,
                    "camera permission requested",
                    mapOf("permission" to "CAMERA"),
                )
                requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            } else {
                showStatus(R.string.qr_camera_denied, true)
            }
        } catch (_: Throwable) {
            showStatus(R.string.qr_camera_unavailable, false)
        }
    }

    override fun onPause() {
        resumed = false
        stopCamera()
        super.onPause()
    }

    override fun onDestroy() {
        resumed = false
        stopCamera()
        closed = true
        super.onDestroy()
    }

    private fun hasPermission() =
        checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun showStatus(text: Int, canGrant: Boolean) {
        statusText.setText(text)
        grant.visibility = if (canGrant) View.VISIBLE else View.GONE
        status.visibility = View.VISIBLE
        torch.visibility = View.GONE
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (code != REQ_CAMERA || isFinishing || isDestroyed) return
        val granted = results.isNotEmpty() && results[0] == PackageManager.PERMISSION_GRANTED
        AppLog.i(
            LogComponent.DIAG,
            LogEvents.SYS_PERMISSION_RESULT,
            "camera permission result",
            mapOf("permission" to "CAMERA", "granted" to granted),
        )
        if (granted) {
            status.visibility = View.GONE
            if (resumed && preview.isAvailable) startCamera()
        } else {
            showStatus(R.string.qr_camera_denied, true)
        }
    }

    private fun grantCamera() {
        try {
            if (shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
                requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            } else {
                startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)),
                )
            }
        } catch (_: Throwable) {
        }
    }

    // ---- Camera ----

    @SuppressLint("MissingPermission")
    private fun startCamera() {
        if (!resumed || importing || isFinishing || isDestroyed || !preview.isAvailable ||
            !hasPermission() || openingGen != null || camThread != null
        ) return
        val gen = ++cameraGen
        try {
            val mgr = getSystemService(Context.CAMERA_SERVICE) as CameraManager
            val ids = mgr.cameraIdList
            if (ids.isEmpty()) {
                showStatus(R.string.qr_camera_unavailable, false)
                return
            }
            val id = ids.firstOrNull {
                mgr.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) ==
                    CameraCharacteristics.LENS_FACING_BACK
            } ?: ids[0]
            val ch = mgr.getCameraCharacteristics(id)
            val map = ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            if (map == null) {
                showStatus(R.string.qr_camera_unavailable, false)
                return
            }
            sensorOrientation = ch.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            val viewLong = maxOf(preview.width, preview.height).toFloat()
            val viewShort = minOf(preview.width, preview.height).toFloat().coerceAtLeast(1f)
            val viewRatio = viewLong / viewShort
            val pSizes = map.getOutputSizes(SurfaceTexture::class.java).orEmpty()
                .filter { it.width <= MAX_PREVIEW_W && it.height <= 1440 }
            val pChoice = best(pSizes, viewRatio) ?: map.getOutputSizes(SurfaceTexture::class.java)?.firstOrNull()
            val allYuv = map.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
            val aSizes = allYuv.filter { it.width <= MAX_ANALYSIS_W && it.height <= MAX_ANALYSIS_H }
            val aChoice = (pChoice?.let { best(aSizes, it.width.toFloat() / it.height) }
                ?: aSizes.firstOrNull()
                ?: allYuv.minByOrNull { it.width.toLong() * it.height.toLong() })
            if (pChoice == null || aChoice == null) {
                showStatus(R.string.qr_camera_unavailable, false)
                return
            }
            previewSize = pChoice
            val flash = ch.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            val afModes = ch.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: IntArray(0)
            val continuousAf = afModes.contains(CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)

            val st = preview.surfaceTexture ?: return
            st.setDefaultBufferSize(pChoice.width, pChoice.height)
            configureTransform()
            val t = HandlerThread("qr-camera").also { it.start() }
            val h = Handler(t.looper)
            camThread = t
            handler = h
            val r = ImageReader.newInstance(aChoice.width, aChoice.height, ImageFormat.YUV_420_888, 2)
            reader = r
            val decoder = Decoder()
            r.setOnImageAvailableListener({ ir -> decoder.analyze(ir, gen) }, h)
            previewSurface = Surface(st)
            val fps = ch.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES)
                ?.filter { it.upper <= 20 && it.lower <= 15 }
                ?.maxWithOrNull(compareBy<Range<Int>> { it.lower }.thenBy { it.upper })
            openingGen = gen
            mgr.openCamera(id, object : CameraDevice.StateCallback() {
                private fun accept(camera: CameraDevice): Boolean {
                    val pending = openingGen == gen
                    if (pending) openingGen = null
                    if (gen == cameraGen) return true
                    runCatching { camera.close() }
                    // A resume may have been waiting for this outstanding open.
                    if (pending) startCamera()
                    return false
                }

                override fun onOpened(camera: CameraDevice) {
                    if (!accept(camera)) return
                    device = camera
                    AppLog.d(LogComponent.DIAG, LogEvents.LOG_MESSAGE, "camera opened")
                    createSession(gen, camera, continuousAf, flash, fps)
                }

                override fun onDisconnected(camera: CameraDevice) {
                    if (!accept(camera)) return
                    device = camera
                    cameraFailure("camera disconnected")
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    if (!accept(camera)) return
                    device = camera
                    cameraFailure("camera error $error")
                }
            }, callbacks)
        } catch (e: Throwable) {
            openingGen = null
            cameraFailure("camera start failed", e)
        }
    }

    private fun cameraFailure(message: String, cause: Throwable? = null) {
        AppLog.e(LogComponent.DIAG, LogEvents.SYS_CAMERA_ERROR, message, throwable = cause)
        stopCamera()
        if (!isFinishing && !isDestroyed) showStatus(R.string.qr_camera_unavailable, false)
    }

    private fun createSession(
        gen: Long, camera: CameraDevice, continuousAf: Boolean, flash: Boolean, fps: Range<Int>?,
    ) {
        try {
            val p = checkNotNull(previewSurface)
            val analysis = checkNotNull(reader).surface
            val b = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
            b.addTarget(p)
            b.addTarget(analysis)
            if (continuousAf) {
                b.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
            }
            if (fps != null) b.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, fps)
            request = b
            camera.createCaptureSession(listOf(p, analysis), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(s: CameraCaptureSession) {
                    if (gen != cameraGen) {
                        runCatching { s.close() }
                        return
                    }
                    session = s
                    try {
                        s.setRepeatingRequest(b.build(), null, callbacks)
                        status.visibility = View.GONE
                        torch.visibility = if (flash) View.VISIBLE else View.GONE
                        updateTorchIcon()
                    } catch (e: Throwable) {
                        cameraFailure("camera capture failed", e)
                    }
                }

                override fun onConfigureFailed(s: CameraCaptureSession) {
                    runCatching { s.close() }
                    if (gen == cameraGen) cameraFailure("camera configure failed")
                }
            }, callbacks)
        } catch (e: Throwable) {
            cameraFailure("camera session failed", e)
        }
    }

    /** Closest aspect ratio wins; among those the largest. */
    private fun best(sizes: List<android.util.Size>, ratio: Float): android.util.Size? =
        sizes.minWithOrNull(
            compareBy<android.util.Size> { Math.round(Math.abs(it.width.toFloat() / it.height - ratio) * 20) }
                .thenByDescending { it.width.toLong() * it.height },
        )

    /** Rotates and center-crops the camera buffer so the preview is never stretched or turned. */
    private fun configureTransform() {
        val vw = preview.width.toFloat()
        val vh = preview.height.toFloat()
        val pw = previewSize.width.toFloat()
        val ph = previewSize.height.toFloat()
        if (vw <= 0 || vh <= 0 || pw <= 0 || ph <= 0) return
        @Suppress("DEPRECATION")
        val rotation = windowManager.defaultDisplay.rotation
        val m = Matrix()
        val view = RectF(0f, 0f, vw, vh)
        val cx = view.centerX()
        val cy = view.centerY()
        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            val buf = RectF(0f, 0f, ph, pw)
            buf.offset(cx - buf.centerX(), cy - buf.centerY())
            m.setRectToRect(view, buf, Matrix.ScaleToFit.FILL)
            val scale = maxOf(vh / ph, vw / pw)
            m.postScale(scale, scale, cx, cy)
            m.postRotate(90f * (rotation - 2), cx, cy)
        } else {
            // Portrait: the buffer is landscape and the sensor is usually turned 90 degrees.
            val turned = sensorOrientation == 90 || sensorOrientation == 270
            val bw = if (turned) ph else pw
            val bh = if (turned) pw else ph
            val scale = maxOf(vw / bw, vh / bh)
            // TextureView stretches the buffer to the view; undo that, then cover the view.
            m.setScale((bw * scale) / vw, (bh * scale) / vh, cx, cy)
            if (rotation == Surface.ROTATION_180) m.postRotate(180f, cx, cy)
        }
        preview.setTransform(m)
    }

    private fun toggleTorch() {
        val old = torchOn
        val b = request ?: return
        val s = session ?: return
        try {
            b.set(CaptureRequest.FLASH_MODE, if (!old) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF)
            s.setRepeatingRequest(b.build(), null, callbacks)
            torchOn = !old
        } catch (_: Throwable) {
            runCatching {
                b.set(CaptureRequest.FLASH_MODE, if (old) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF)
            }
        }
        if (old != torchOn) {
            AppLog.i(
                LogComponent.UI,
                LogEvents.UI_TOGGLE_CHANGE,
                "torch toggled",
                mapOf("setting" to "torch", "value" to torchOn, "old" to old),
            )
        }
        updateTorchIcon()
    }

    private fun updateTorchIcon() =
        torch.setImageResource(if (torchOn) R.drawable.ic_flash_on else R.drawable.ic_flash_off)

    private fun stopCamera() {
        cameraGen++
        torchOn = false
        if (::torch.isInitialized) {
            updateTorchIcon()
            torch.visibility = View.GONE
        }
        runCatching { session?.close() }
        session = null
        runCatching { device?.close() }
        device = null
        reader?.let { old ->
            runCatching { old.setOnImageAvailableListener(null, null) }
            // Never invalidate a plane buffer while the decoder is copying it.
            if (handler?.post { runCatching { old.close() } } != true) runCatching { old.close() }
        }
        reader = null
        runCatching { previewSurface?.release() }
        previewSurface = null
        request = null
        camThread?.quitSafely()
        camThread = null
        handler = null
    }

    private fun Decoder.analyze(ir: ImageReader, gen: Long) {
        if (gen != cameraGen) return
        val image = try { ir.acquireLatestImage() } catch (_: Throwable) { null } ?: return
        try {
            val now = SystemClock.elapsedRealtime()
            if (now - lastAnalyzeMs < ANALYZE_INTERVAL_MS) return
            lastAnalyzeMs = now
            val plane = image.planes[0]
            val buf = plane.buffer
            val len = buf.remaining()
            if (yBuf.size < len) yBuf = ByteArray(len)
            buf.get(yBuf, 0, len)
            val needed = image.width * image.height
            if (plane.rowStride != image.width && packedBuf.size < needed) {
                packedBuf = ByteArray(needed)
            }
            val n = frameCount++
            val raw = QrBitmap.decodeYuv(
                yData = yBuf,
                width = image.width,
                height = image.height,
                rowStride = plane.rowStride,
                // Inverted codes must also be detectable on every absence check.
                tryInverted = failedPayload != null || n % INVERT_EVERY_N == 0,
                yDataLen = len,
                packedBuf = packedBuf,
                reader = qrReader,
            )
            callbacks.post { handleScannedText(raw, gen) }
        } catch (_: Throwable) {
            // Ignore malformed frames.
        } finally {
            image.close()
        }
    }

    private fun handleScannedText(raw: String?, gen: Long? = null) {
        if (isFinishing || isDestroyed) return
        if (gen != null) {
            if (gen != cameraGen || !resumed || importing) return
            if (raw == null) {
                if (failedPayload != null && ++absentFrames >= ABSENT_FRAMES) failedPayload = null
                return
            }
            absentFrames = 0
            if (raw == failedPayload) return
            failedPayload = null
            importing = true
            stopCamera()
        }
        if (raw == null) return
        val source = if (gen == null) "gallery" else "camera"
        val op = AppLog.startOp(
            LogComponent.UI,
            "ui.qr.scan",
            "qr scan import",
            fields = mapOf("origin" to source),
        )
        errorView.visibility = View.GONE
        hint.setText(R.string.qr_importing)
        thread {
            try {
                val res = ProfileImporter.importQr(this, raw, parentOp = op, isCancelled = { closed })
                op.end(fields = mapOf("count" to res.count))
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    val msg = try {
                        if (res.count == 1) getString(R.string.qr_imported_one, res.firstName)
                        else getString(R.string.qr_imported_many, res.count)
                    } catch (_: Throwable) {
                        res.firstName
                    }
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                    setResult(
                        RESULT_OK,
                        Intent().putExtra(EXTRA_IMPORTED_NAME, res.firstName).putExtra(EXTRA_IMPORTED_COUNT, res.count),
                    )
                    finish()
                }
            } catch (e: Throwable) {
                op.end(throwable = e, fields = mapOf("is_oom" to (e is OutOfMemoryError)))
                runOnUiThread {
                    importing = false
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    failedPayload = raw
                    absentFrames = 0
                    startCamera()
                    hint.setText(R.string.qr_scan_hint)
                    errorView.text = e.message ?: getString(R.string.qr_image_failed)
                    errorView.visibility = View.VISIBLE
                }
            }
        }
    }

    // ---- Gallery ----

    private fun pickImage() {
        if (importing) return
        importing = true
        stopCamera()
        try {
            startActivityForResult(
                Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "image/*"
                },
                REQ_PICK,
            )
        } catch (_: Throwable) {
            try {
                startActivityForResult(Intent(Intent.ACTION_GET_CONTENT).apply { type = "image/*" }, REQ_PICK)
            } catch (_: Throwable) {
                importing = false
                startCamera()
                showError(getString(R.string.qr_image_failed))
            }
        }
    }

    private fun showError(text: String) {
        errorView.text = text
        errorView.visibility = View.VISIBLE
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        if (requestCode != REQ_PICK) return
        if (resultCode != RESULT_OK || uri == null) {
            importing = false
            startCamera()
            return
        }
        importing = true
        stopCamera()
        errorView.visibility = View.GONE
        hint.setText(R.string.qr_importing)
        thread {
            var failed = false
            val raw = try {
                decodeImage(uri)
            } catch (e: Throwable) {
                failed = true
                // Only the failure, never the picture's contents.
                AppLog.e(
                    LogComponent.UI,
                    LogEvents.UI_QR_SCAN_END,
                    "gallery image decode failed",
                    mapOf("origin" to "gallery", "is_oom" to (e is OutOfMemoryError)),
                    throwable = e,
                    result = "error",
                )
                null
            }
            if (raw != null) {
                AppLog.d(LogComponent.UI, LogEvents.LOG_MESSAGE, "gallery image decoded")
                runOnUiThread { handleScannedText(raw) }
            } else {
                runOnUiThread {
                    importing = false
                    startCamera()
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    hint.setText(R.string.qr_scan_hint)
                    showError(getString(if (failed) R.string.qr_image_failed else R.string.qr_not_found_image))
                }
            }
        }
    }

    /** Reads the picture downsampled to at most 1600 px: a 50 MP photo never runs out of memory. */
    private fun decodeImage(uri: Uri): String? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw IllegalStateException("not an image")
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > MAX_IMAGE_SIDE) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
            ?: throw IllegalStateException("not an image")
        try {
            return QrBitmap.decodeBitmap(bmp)
        } finally {
            bmp.recycle()
        }
    }
}

