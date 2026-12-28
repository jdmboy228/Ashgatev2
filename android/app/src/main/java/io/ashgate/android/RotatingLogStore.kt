package io.ashgate.android

import java.io.BufferedOutputStream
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
 * The writer lock protects rotation and snapshot creation. Scans use
 * independent handles so renames cannot change the files being read.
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
        const val WRITE_BUFFER_BYTES = 16 * 1024
        const val NEWLINE: Byte = 10
        const val CARRIAGE_RETURN: Byte = 13
    }

    /** Where the previous active file went after one rotation. */
    private class RotationInfo(val file: String, val sizeBytes: Long, val archive: String)

    private val lock = Any()
    private var activeOut: BufferedOutputStream? = null
    private var activeBytes: Long = 0L

    /** Number of times the active log file was opened; inspected by unit tests. */
    @Volatile
    internal var streamOpenCount: Int = 0
        private set

    init {
        require(maxFileBytes > 0) { "maxFileBytes must be positive" }
        require(maxFiles >= 1) { "maxFiles must be at least 1" }
    }

    /**
     * Appends one record line (a newline is added). When [flush] is true
     * (the default for direct callers and crash paths), the buffered stream is
     * flushed immediately; batched callers such as [AppLog]'s writer loop pass
     * `flush = false` and call [flush] once the queue drains. When the write
     * rotates the file, [onRotate] is called after the lock is released, so a
     * callback that appends a record cannot deadlock the store.
     */
    fun appendLine(line: String, flush: Boolean = true) {
        var rotated: RotationInfo? = null
        synchronized(lock) {
            if (!dir.isDirectory) dir.mkdirs()
            val bytes = (line + "\n").toByteArray(Charsets.UTF_8)
            val active = activeFile()
            val currentSize = if (activeOut != null) {
                activeBytes
            } else if (active.isFile) {
                active.length()
            } else {
                0L
            }
            if (currentSize > 0 && currentSize + bytes.size > maxFileBytes) {
                rotated = rotateLocked()
            }
            try {
                val out = ensureOpenLocked()
                out.write(bytes)
                activeBytes += bytes.size
                if (flush) out.flush()
            } catch (_: IOException) {
                // Close any broken handle so the next append reopens cleanly.
                closeStreamLocked()
            }
        }
        val info = rotated ?: return
        try {
            onRotate?.invoke(info.file, info.sizeBytes, info.archive)
        } catch (_: RuntimeException) {
            // A logging callback must never break the caller either.
        }
    }

    /** Flushes buffered bytes to the active log file. */
    fun flush() {
        synchronized(lock) {
            flushLocked()
        }
    }

    /** Flushes and closes the active log file stream. */
    fun close() {
        synchronized(lock) {
            closeStreamLocked()
        }
    }

    private fun ensureOpenLocked(): BufferedOutputStream {
        activeOut?.let { return it }
        val active = activeFile()
        activeBytes = if (active.isFile) active.length() else 0L
        val out = BufferedOutputStream(FileOutputStream(active, true), WRITE_BUFFER_BYTES)
        activeOut = out
        streamOpenCount++
        return out
    }

    private fun flushLocked() {
        try {
            activeOut?.flush()
        } catch (_: IOException) {
            closeStreamLocked()
        }
    }

    private fun closeStreamLocked() {
        val out = activeOut ?: return
        activeOut = null
        try {
            out.flush()
        } catch (_: IOException) {
        }
        try {
            out.close()
        } catch (_: IOException) {
        }
    }

    /** Existing log files, oldest (highest archive index) first. */
    fun listFilesOldestFirst(): List<File> = synchronized(lock) {
        flushLocked()
        listFilesOldestFirstLocked()
    }

    /** Existing log files, newest (active file) first. */
    fun listFilesNewestFirst(): List<File> = synchronized(lock) {
        flushLocked()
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
        isCancelled: () -> Boolean = { false },
    ): List<LogRecord> {
        if (maxLines <= 0 || isCancelled()) return emptyList()
        val result = ArrayList<LogRecord>(minOf(maxLines, 128))
        val files = mutableListOf<Pair<RandomAccessFile, Long>>()
        try {
            synchronized(lock) {
                flushLocked()
                for (file in listFilesOldestFirstLocked().asReversed()) {
                    val length = file.length()
                    try {
                        files.add(RandomAccessFile(file, "r") to length)
                    } catch (_: IOException) {
                        // A missing archive need not prevent reading the others.
                    }
                }
            }
            for ((file, length) in files) {
                if (isCancelled()) return emptyList()
                forEachLineReverse(file, length, isCancelled) { line ->
                    if (isCancelled()) return@forEachLineReverse false
                    val record = LogFormatter.parseJsonLine(line)
                    if (record != null && matches(record, minLevel, exactLevel, component)) result.add(record)
                    result.size < maxLines
                }
                if (result.size >= maxLines) break
            }
            return if (isCancelled()) emptyList() else result
        } finally {
            for ((file, _) in files) {
                try { file.close() } catch (_: IOException) {}
            }
        }
    }

    /** Deletes every log file owned by this store. */
    fun clear() {
        synchronized(lock) {
            closeStreamLocked()
            activeBytes = 0L
            for (file in ownedFilesLocked()) {
                file.delete()
            }
        }
    }

    /** Total size of the log files in bytes. */
    fun totalSizeBytes(): Long = synchronized(lock) {
        flushLocked()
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
        closeStreamLocked()
        activeBytes = 0L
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
     * Calls [action] for each line of [raf], last line first. Lines are read
     * in byte chunks from the end, so a 5 MB file costs one chunk of memory;
     * UTF-8 never contains a 0x0A byte inside a multi-byte sequence, so
     * splitting on newlines is safe. Stops when [action] returns false.
     */
    private fun forEachLineReverse(
        raf: RandomAccessFile, length: Long, isCancelled: () -> Boolean, action: (String) -> Boolean,
    ) {
        var pending = ByteArray(0)
        try {
            var position = length
            while (position > 0) {
                if (isCancelled()) return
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
