package io.ashgate.android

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
 * Read-only door to the ZIP archives in the export cache.
 *
 * The share sheet hands the receiving app a granted `content://` URI; the
 * provider validates the name on every call, so only `.zip` files inside
 * `cacheDir/log_export` can be read and nothing can be written.
 */
class LogExportProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String = "application/zip"

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException("read-only provider")
        return ParcelFileDescriptor.open(exportFile(uri), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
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
        selectionArgs: Array<out String>?,
    ): Int = throw UnsupportedOperationException("Read-only provider")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("Read-only provider")

    /** The archive named by [uri], if and only if it is a `.zip` directly in the export cache. */
    private fun exportFile(uri: Uri): File {
        val ctx = context ?: throw FileNotFoundException("no context")
        if (!"content".equals(uri.scheme, ignoreCase = true)) throw FileNotFoundException("bad scheme")
        if (uri.authority != ctx.packageName + LogExporter.PROVIDER_SUFFIX) {
            throw FileNotFoundException("bad authority")
        }
        val name = uri.lastPathSegment ?: throw FileNotFoundException("no file name")
        if (name.isEmpty() ||
            name.contains("..") ||
            name.contains('/') ||
            name.contains('\\') ||
            !name.endsWith(".zip", ignoreCase = true)
        ) {
            throw FileNotFoundException("bad file name")
        }
        val dir = LogExporter.exportDir(ctx)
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
