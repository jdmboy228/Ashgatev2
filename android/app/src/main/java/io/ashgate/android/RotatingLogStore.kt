package io.ashgate.android

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile

/**
 * Append-only JSON Lines files with size-based rotation.
 *
 * The active file is `<baseName>.<extension>`; archives are
 * `<baseName>.1.<extension>` (newest) through `<baseName>.<maxFiles-1>.<extension>`
 * (oldest). At most [maxFiles] files are kept in total.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests. Every
 * entry point is serialized on one lock, which keeps rotation, reads and
 * [clear] consistent while the writer thread appends.
 */
class RotatingLogStore(
    val dir: File,
    val baseName: String = "ashgate",
    val extension: String = "jsonl",
    val maxFileBytes: Long = 5L * 1024 * 1024,
    val maxFiles: Int = 5,
    private val onRotate: ((file: String, sizeBytes: Long, archive: String) -> Unit)? = null,
) {
    private companion object {
        const val READ_CHUNK_BYTES = 8 * 1024
        const val NEWLINE: Byte = 10
        const val CARRIAGE_RETURN: Byte = 13
    }

    /** Where the previous active file went after one rotation. */
    private class RotationInfo(val file: String, val sizeBytes: Long, val archive: String)

    private val lock = Any()

    init {
        require(maxFileBytes > 0) { "maxFileBytes must be positive" }
        require(maxFiles >= 1) { "maxFiles must be at least 1" }
    }

    /**
     * Appends one record line (a newline is added) and flushes it. When the
     * write rotates the file, [onRotate] is called after the lock is released,
     * so a callback that appends a record cannot deadlock the store.
     */
    fun appendLine(line: String) {
        var rotated: RotationInfo? = null
        synchronized(lock) {
            if (!dir.isDirectory) dir.mkdirs()
            val bytes = (line + "\n").toByteArray(Charsets.UTF_8)
            val active = activeFile()
            if (active.isFile && active.length() > 0 && active.length() + bytes.size > maxFileBytes) {
                rotated = rotateLocked()
            }
            try {
                FileOutputStream(activeFile(), true).use { out ->
                    out.write(bytes)
                    out.flush()
                }
            } catch (_: IOException) {
                // Logging must never break the caller: a full or missing disk
                // only costs the record.
            }
        }
        val info = rotated ?: return
        try {
            onRotate?.invoke(info.file, info.sizeBytes, info.archive)
        } catch (_: RuntimeException) {
            // A logging callback must never break the caller either.
        }
    }

    /** Existing log files, oldest (highest archive index) first. */
    fun listFilesOldestFirst(): List<File> = synchronized(lock) { listFilesOldestFirstLocked() }

    /** Existing log files, newest (active file) first. */
    fun listFilesNewestFirst(): List<File> = synchronized(lock) {
        listFilesOldestFirstLocked().reversed()
    }

    /**
     * Reads up to [maxLines] records, newest first, optionally filtered by
     * minimum or exact level and by component.
     */
    fun readRecent(
        maxLines: Int = 500,
        minLevel: LogLevel? = null,
        exactLevel: LogLevel? = null,
        component: String? = null,
    ): List<LogRecord> {
        if (maxLines <= 0) return emptyList()
        synchronized(lock) {
            val result = ArrayList<LogRecord>(minOf(maxLines, 128))
            val files = listFilesOldestFirstLocked().reversed()
            for (file in files) {
                forEachLineReverse(file) { line ->
                    val record = LogFormatter.parseJsonLine(line)
                    if (record == null ||
                        !matches(record, minLevel, exactLevel, component)
                    ) {
                        return@forEachLineReverse true
                    }
                    result.add(record)
                    result.size < maxLines
                }
                if (result.size >= maxLines) break
            }
            return result
        }
    }

    /** Deletes every log file owned by this store. */
    fun clear() {
        synchronized(lock) {
            for (file in ownedFilesLocked()) {
                file.delete()
            }
        }
    }

    /** Total size of the log files in bytes. */
    fun totalSizeBytes(): Long = synchronized(lock) {
        var total = 0L
        for (file in ownedFilesLocked()) {
            total += file.length()
        }
        total
    }

    private fun matches(
        record: LogRecord,
        minLevel: LogLevel?,
        exactLevel: LogLevel?,
        component: String?,
    ): Boolean {
        if (exactLevel != null) {
            if (record.level != exactLevel) return false
        } else if (minLevel != null && record.level.priority < minLevel.priority) {
            return false
        }
        if (component != null) {
            val want = LogComponent.fromName(component)?.wireName ?: component
            val have = LogComponent.fromName(record.component)?.wireName ?: record.component
            if (!want.equals(have, ignoreCase = true)) return false
        }
        return true
    }

    private fun listFilesOldestFirstLocked(): List<File> {
        val files = ArrayList<File>(maxFiles)
        for (index in maxFiles - 1 downTo 1) {
            val file = archiveFile(index)
            if (file.isFile) files.add(file)
        }
        val active = activeFile()
        if (active.isFile) files.add(active)
        return files
    }

    private fun rotateLocked(): RotationInfo? {
        val active = activeFile()
        val size = if (active.isFile) active.length() else 0L
        if (maxFiles <= 1) {
            val existed = active.isFile
            active.delete()
            return if (existed) RotationInfo(active.name, size, "") else null
        }
        archiveFile(maxFiles - 1).delete()
        for (index in maxFiles - 1 downTo 2) {
            val source = archiveFile(index - 1)
            if (source.isFile) {
                move(source, archiveFile(index))
            }
        }
        if (!active.isFile) return null
        val archive = archiveFile(1)
        move(active, archive)
        return RotationInfo(active.name, size, archive.name)
    }

    private fun move(source: File, target: File) {
        if (target.exists()) target.delete()
        if (source.renameTo(target)) return
        try {
            source.copyTo(target, overwrite = true)
        } catch (_: IOException) {
            return
        }
        source.delete()
    }

    private fun ownedFilesLocked(): List<File> {
        val files = dir.listFiles() ?: return emptyList()
        val owned = ArrayList<File>(files.size)
        for (file in files) {
            if (file.isFile && isLogFileName(file.name)) owned.add(file)
        }
        return owned
    }

    private fun isLogFileName(name: String): Boolean {
        if (name == "$baseName.$extension") return true
        val prefix = "$baseName."
        val suffix = ".$extension"
        if (name.length <= prefix.length + suffix.length) return false
        if (!name.startsWith(prefix) || !name.endsWith(suffix)) return false
        val middle = name.substring(prefix.length, name.length - suffix.length)
        for (c in middle) {
            if (!c.isDigit()) return false
        }
        return true
    }

    private fun activeFile(): File = File(dir, "$baseName.$extension")

    private fun archiveFile(index: Int): File = File(dir, "$baseName.$index.$extension")

    /**
     * Calls [action] for each line of [file], last line first. Lines are read
     * in byte chunks from the end, so a 5 MB file costs one chunk of memory;
     * UTF-8 never contains a 0x0A byte inside a multi-byte sequence, so
     * splitting on newlines is safe. Stops when [action] returns false.
     */
    private fun forEachLineReverse(file: File, action: (String) -> Boolean) {
        var pending = ByteArray(0)
        try {
            RandomAccessFile(file, "r").use { raf ->
                var position = raf.length()
                while (position > 0) {
                    val readLength = minOf(READ_CHUNK_BYTES.toLong(), position).toInt()
                    position -= readLength
                    val chunk = ByteArray(readLength)
                    raf.seek(position)
                    raf.readFully(chunk)
                    val combined = ByteArray(readLength + pending.size)
                    chunk.copyInto(combined, 0)
                    pending.copyInto(combined, readLength)
                    var end = combined.size
                    var index = combined.size - 1
                    while (index >= 0) {
                        if (combined[index] == NEWLINE) {
                            if (!emitLine(combined, index + 1, end, action)) return
                            end = index
                        }
                        index--
                    }
                    pending = combined.copyOfRange(0, end)
                }
            }
        } catch (_: IOException) {
            return
        }
        if (pending.isNotEmpty()) {
            emitLine(pending, 0, pending.size, action)
        }
    }

    private fun emitLine(bytes: ByteArray, from: Int, to: Int, action: (String) -> Boolean): Boolean {
        var end = to
        if (end > from && bytes[end - 1] == CARRIAGE_RETURN) end--
        if (end <= from) return true
        val line = String(bytes, from, end - from, Charsets.UTF_8)
        if (line.isBlank()) return true
        return action(line)
    }
}
