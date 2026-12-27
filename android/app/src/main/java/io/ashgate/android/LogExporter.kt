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
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Builds the ZIP archive behind the «Экспорт» button.
 *
 * The layout matches the desktop bundle (§5.2 of the schema):
 * 1. `summary.md` — the first file to read, rendered by [LogSummary];
 * 2. `system.json` — the app, the device and this run in snake_case;
 * 3. `logs/<file>` — every rotating log file exactly as written on disk.
 *
 * The whole export is one `diag.export` operation, flushed before the summary
 * is read, so its `.start` record also appears inside the archive. It goes to
 * the cache and is shared through [LogExportProvider] after publication.
 */
object LogExporter {
    /** Suffix of the provider authority: `${applicationId}.logexport`. */
    const val PROVIDER_SUFFIX = ".logexport"

    private const val CACHE_DIR = "log_export"
    private const val SUMMARY_ENTRY = "summary.md"
    private const val SYSTEM_ENTRY = "system.json"
    private const val LOGS_PREFIX = "logs/"
    private const val ZIP_SUFFIX = ".zip"

    private const val EXPORT_EVENT = "diag.export"

    /** Anything outside this set is replaced in a file name. */
    private val UNSAFE = Regex("[^A-Za-z0-9._-]")

    /** The cache directory the provider serves; only completed `.zip` files are readable. */
    fun exportDir(ctx: Context): File = File(ctx.applicationContext.cacheDir, CACHE_DIR)

    /** The app and device block shared by `summary.md` and `system.json`. */
    @Suppress("DEPRECATION")
    fun buildMeta(ctx: Context): SummaryMeta {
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
        return SummaryMeta(
            appVersion = info?.versionName ?: "",
            versionCode = versionCode,
            androidVersion = Build.VERSION.RELEASE ?: "",
            sdkInt = Build.VERSION.SDK_INT,
            abi = Build.SUPPORTED_ABIS.joinToString(","),
            deviceModel = Build.MODEL ?: "",
            manufacturer = Build.MANUFACTURER ?: "",
            runId = AppLog.runId,
            logLevel = AppLog.minLevel.shortName,
            collectedAt = LogFormatter.formatTimestamp(System.currentTimeMillis()),
        )
    }

    /** `system.json`: the same facts as the header, in snake_case like the desktop. */
    private fun buildSystemJson(meta: SummaryMeta): String {
        val json = JSONObject()
        json.put("collected_at", meta.collectedAt)
        json.put("ashgate_version", meta.appVersion)
        json.put("version_code", meta.versionCode)
        json.put("platform", "android")
        json.put("android_version", meta.androidVersion)
        json.put("sdk_int", meta.sdkInt)
        json.put("abi", meta.abi)
        json.put("device_model", meta.deviceModel)
        json.put("manufacturer", meta.manufacturer)
        json.put("run_id", meta.runId)
        json.put("log_level", meta.logLevel)
        return json.toString(2)
    }

    /**
     * Opens one `diag.export` operation, flushes the queue (so its `.start`
     * record is already on disk), writes a fresh archive and returns it.
     *
     * The archive always carries `summary.md`, `system.json` and the `logs/`
     * directory, even before the first log line exists.
     */
    @Synchronized
    fun exportZip(ctx: Context, opId: String? = null): File {
        val app = ctx.applicationContext
        val op = AppLog.startOp(
            component = LogComponent.DIAG,
            eventBase = EXPORT_EVENT,
            msg = "export diagnostic zip",
            opId = opId,
        )
        var file: File? = null
        try {
            // Make `diag.export.start` visible in the files this export reads.
            AppLog.flushSync(1500L)
            val dir = exportDir(app)
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) {
                throw IOException("cannot create " + dir)
            }
            val cutoff = System.currentTimeMillis() - 24 * 60 * 60 * 1000L
            dir.listFiles()?.forEach { old ->
                if (old.isFile && old.name.startsWith("ashgate-logs-") &&
                    old.name.endsWith(ZIP_SUFFIX) && old.lastModified() in 1L until cutoff
                ) old.delete()
            }
            val meta = buildMeta(app)
            val logs = AppLog.store()?.listFilesOldestFirst() ?: emptyList()
            val summary = LogSummary.generate(logs, meta)

            val target = File(dir, archiveName())
            val temp = File(dir, target.name + ".tmp")
            file = temp
            var copied = 0
            ZipOutputStream(BufferedOutputStream(FileOutputStream(temp))).use { zip ->
                zip.putNextEntry(ZipEntry(SUMMARY_ENTRY))
                zip.write(summary.markdown.toByteArray(Charsets.UTF_8))
                zip.closeEntry()

                zip.putNextEntry(ZipEntry(SYSTEM_ENTRY))
                zip.write(buildSystemJson(meta).toByteArray(Charsets.UTF_8))
                zip.closeEntry()

                for (log in logs) {
                    if (!log.isFile || log.length() == 0L) continue
                    try {
                        zip.putNextEntry(ZipEntry(LOGS_PREFIX + safeName(log.name)))
                        log.inputStream().use { input -> input.copyTo(zip) }
                        zip.closeEntry()
                        copied++
                    } catch (_: IOException) {
                        // The store may rotate or delete a file while it is copied.
                        try {
                            zip.closeEntry()
                        } catch (_: IOException) {
                            // The entry was never opened or is already closed.
                        }
                    }
                }
            }
            if (!temp.renameTo(target)) throw IOException("cannot publish log archive")
            op.end(
                fields = mapOf(
                    "out" to target.name,
                    "files" to copied,
                    "size_bytes" to target.length(),
                ),
            )
            return target
        } catch (t: Throwable) {
            file?.delete()
            op.end(throwable = t)
            throw t
        }
    }

    /** `content://<applicationId>.logexport/<file name>`; the provider checks the name again. */
    fun shareUri(ctx: Context, file: File): Uri = Uri.Builder()
        .scheme("content")
        .authority(ctx.packageName + PROVIDER_SUFFIX)
        .appendPath(file.name)
        .build()

    /** `ashgate-logs-<runId>-<yyyyMMdd-HHmmss>-<uuid>.zip`, only safe ASCII characters. */
    private fun archiveName(): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return safeName("ashgate-logs-" + AppLog.runId + "-" + stamp + "-" + UUID.randomUUID()) + ZIP_SUFFIX
    }

    private fun safeName(raw: String): String {
        val safe = UNSAFE.replace(raw, "-")
        return if (safe.isEmpty()) "logs" else safe
    }
}
