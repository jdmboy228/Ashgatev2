package app.ashgate.stress.data

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.security.ReportSanitizer
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Exports sanitized JSON and TXT reports to `cacheDir/stress_export/` and builds
 * share intents backed by [ReportExportProvider].
 */
object ReportExporter {
    const val PROVIDER_SUFFIX = ".reportexport"
    private const val CACHE_DIR = "stress_export"
    private const val MAX_KEPT_FILES = 10

    enum class Format(val ext: String, val mimeType: String) {
        JSON("json", "application/json"),
        TXT("txt", "text/plain")
    }

    data class ExportedFile(
        val file: File,
        val uri: Uri,
        val mimeType: String
    )

    fun exportDir(ctx: Context): File = File(ctx.applicationContext.cacheDir, CACHE_DIR)

    fun exportReport(
        ctx: Context,
        report: StressReport,
        format: Format,
        extraSecrets: Collection<String> = emptyList()
    ): ExportedFile {
        val app = ctx.applicationContext
        val dir = exportDir(app)
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("Cannot create export directory: $dir")
        }

        val content = when (format) {
            Format.JSON -> ReportSanitizer.formatReportJson(report, extraSecrets)
            Format.TXT -> ReportSanitizer.formatReportText(report, extraSecrets)
        }

        val stamp = formatStamp(report.generatedAtMs)
        val file = File(dir, "ashgate-stress-$stamp.${format.ext}")
        file.writeText(content, StandardCharsets.UTF_8)

        cleanupOldFiles(dir)
        val uri = shareUri(app, file)
        return ExportedFile(file = file, uri = uri, mimeType = format.mimeType)
    }

    fun shareUri(ctx: Context, file: File): Uri = Uri.Builder()
        .scheme("content")
        .authority(ctx.packageName + PROVIDER_SUFFIX)
        .appendPath(file.name)
        .build()

    fun buildShareIntent(ctx: Context, exported: ExportedFile, subject: String): Intent {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = exported.mimeType
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_STREAM, exported.uri)
            clipData = ClipData.newUri(ctx.contentResolver, exported.file.name, exported.uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent.createChooser(send, subject)
    }

    private fun cleanupOldFiles(dir: File) {
        val files = dir.listFiles { f ->
            f.isFile && (f.name.endsWith(".json", ignoreCase = true) || f.name.endsWith(".txt", ignoreCase = true))
        } ?: return
        if (files.size <= MAX_KEPT_FILES) return
        val sorted = files.sortedByDescending { it.lastModified() }
        for (i in MAX_KEPT_FILES until sorted.size) {
            sorted[i].delete()
        }
    }

    private fun formatStamp(epochMs: Long): String {
        val fmt = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("GMT+03:00")
        }
        return fmt.format(Date(epochMs))
    }
}
