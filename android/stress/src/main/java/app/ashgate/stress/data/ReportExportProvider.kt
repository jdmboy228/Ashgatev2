package app.ashgate.stress.data

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

/**
 * Read-only ContentProvider serving sanitized JSON and TXT reports from `cacheDir/stress_export`.
 */
class ReportExportProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? {
        val name = uri.lastPathSegment ?: return null
        return when {
            name.endsWith(".json", ignoreCase = true) -> "application/json"
            name.endsWith(".txt", ignoreCase = true) -> "text/plain"
            else -> null
        }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("read-only provider")
        return ParcelFileDescriptor.open(exportFile(uri), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val file = exportFile(uri)
        val columns = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val cursor = MatrixCursor(columns, 1)
        val row = arrayOfNulls<Any>(columns.size)
        for (index in columns.indices) {
            row[index] = when (columns[index]) {
                OpenableColumns.DISPLAY_NAME -> file.name
                OpenableColumns.SIZE -> file.length()
                else -> null
            }
        }
        cursor.addRow(row)
        return cursor
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? =
        throw UnsupportedOperationException("Read-only provider")

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = throw UnsupportedOperationException("Read-only provider")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("Read-only provider")

    private fun exportFile(uri: Uri): File {
        val ctx = context ?: throw FileNotFoundException("no context")
        if (!"content".equals(uri.scheme, ignoreCase = true)) {
            throw FileNotFoundException("bad scheme")
        }
        if (uri.authority != ctx.packageName + ReportExporter.PROVIDER_SUFFIX) {
            throw FileNotFoundException("bad authority")
        }
        val name = uri.lastPathSegment ?: throw FileNotFoundException("no file name")
        val validExt = name.endsWith(".json", ignoreCase = true) ||
            name.endsWith(".txt", ignoreCase = true)
        if (name.isEmpty() ||
            name.contains("..") ||
            name.contains('/') ||
            name.contains('\\') ||
            !validExt
        ) {
            throw FileNotFoundException("bad file name")
        }
        val dir = ReportExporter.exportDir(ctx)
        val canonicalDir = try {
            dir.canonicalFile
        } catch (_: Exception) {
            throw FileNotFoundException("no export cache")
        }
        val file = try {
            File(dir, name).canonicalFile
        } catch (_: Exception) {
            throw FileNotFoundException("bad file name")
        }
        if (file.parentFile != canonicalDir || !file.isFile) {
            throw FileNotFoundException("no such export")
        }
        return file
    }
}
