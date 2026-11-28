package io.ashgate.android

import android.content.Context
import android.net.Uri
import android.os.Build
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Builds the ZIP archive behind the «Экспорт» button: `header.json` with the
 * app and the device, then the rotating log files exactly as written on disk.
 *
 * The archive goes to the cache, is shared through [LogExportProvider] and is
 * replaced on every export, so old copies never pile up.
 */
object LogExporter {
    /** Suffix of the provider authority: `${applicationId}.logexport`. */
    const val PROVIDER_SUFFIX = ".logexport"

    private const val CACHE_DIR = "log_export"
    private const val HEADER_ENTRY = "header.json"
    private const val ZIP_SUFFIX = ".zip"

    /** Anything outside this set is replaced in a file name. */
    private val UNSAFE = Regex("[^A-Za-z0-9._-]")

    /** The cache directory the provider serves; only `.zip` files belong in it. */
    fun exportDir(ctx: Context): File = File(ctx.applicationContext.cacheDir, CACHE_DIR)

    /**
     * JSON header of an export: the version, the device, the log session and
     * the level, so a log opened elsewhere says what produced it.
     */
    @Suppress("DEPRECATION")
    fun buildHeaderJson(ctx: Context): String {
        val app = ctx.applicationContext
        val info = try {
            app.packageManager.getPackageInfo(app.packageName, 0)
        } catch (_: Exception) {
            null
        }
        val versionCode = if (info == null) {
            0L
        } else if (Build.VERSION.SDK_INT >= 28) {
            info.longVersionCode
        } else {
            info.versionCode.toLong()
        }
        val header = JSONObject()
        header.put("appVersion", info?.versionName ?: "")
        header.put("versionCode", versionCode)
        header.put("deviceModel", Build.MODEL)
        header.put("manufacturer", Build.MANUFACTURER)
        header.put("androidVersion", Build.VERSION.RELEASE)
        header.put("sdkInt", Build.VERSION.SDK_INT)
        header.put("abi", Build.SUPPORTED_ABIS.joinToString(","))
        header.put("sessionId", AppLog.sessionId)
        header.put("logLevel", AppLog.minLevel.shortName)
        header.put("exportedAt", LogFormatter.formatTimestamp(System.currentTimeMillis()))
        return header.toString(2)
    }

    /**
     * Flushes the queue, writes a fresh archive and returns it. A `header.json`
     * entry is always present, even before the first log line exists.
     */
    fun exportZip(ctx: Context): File {
        val app = ctx.applicationContext
        AppLog.flushSync(1500L)
        val dir = exportDir(app)
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("cannot create " + dir)
        }
        dir.listFiles()?.forEach { old ->
            if (old.isFile && old.name.endsWith(ZIP_SUFFIX, ignoreCase = true)) old.delete()
        }
        val file = File(dir, archiveName())
        try {
            ZipOutputStream(BufferedOutputStream(FileOutputStream(file))).use { zip ->
                zip.putNextEntry(ZipEntry(HEADER_ENTRY))
                zip.write(buildHeaderJson(app).toByteArray(Charsets.UTF_8))
                zip.closeEntry()
                val logs = AppLog.store()?.listFilesOldestFirst() ?: emptyList()
                for (log in logs) {
                    if (!log.isFile || log.length() == 0L) continue
                    try {
                        zip.putNextEntry(ZipEntry(safeName(log.name)))
                        log.inputStream().use { input -> input.copyTo(zip) }
                        zip.closeEntry()
                    } catch (_: IOException) {
                        // The store may rotate or delete a file while it is being copied.
                    }
                }
            }
        } catch (t: Throwable) {
            file.delete()
            throw t
        }
        return file
    }

    /** `content://<applicationId>.logexport/<file name>`; the provider checks the name again. */
    fun shareUri(ctx: Context, file: File): Uri = Uri.Builder()
        .scheme("content")
        .authority(ctx.packageName + PROVIDER_SUFFIX)
        .appendPath(file.name)
        .build()

    /** `ashgate-logs-<sessionId>-<yyyyMMdd-HHmmss>.zip`, only safe ASCII characters. */
    private fun archiveName(): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return safeName("ashgate-logs-" + AppLog.sessionId + "-" + stamp) + ZIP_SUFFIX
    }

    private fun safeName(raw: String): String {
        val safe = UNSAFE.replace(raw, "-")
        return if (safe.isEmpty()) "logs" else safe
    }
}
