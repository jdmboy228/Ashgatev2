package io.ashgate.android

import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/**
 * Pure-Kotlin display formatters for [LogsActivity] rows and headers.
 * Zero `android.*` dependencies so formatting is directly JVM-tested.
 */
internal object LogDisplayFormatter {
    private val isoUtcFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
                isLenient = false
            }
    }

    /** «512 Б», «12.0 КБ», «3.4 МБ»: one decimal from a kilobyte up. */
    fun formatSize(bytes: Long, unitB: String, unitKb: String, unitMb: String): String = when {
        bytes < 1024L -> bytes.toString() + " " + unitB
        bytes < 1024L * 1024L -> oneDecimal(bytes / 1024.0) + " " + unitKb
        else -> oneDecimal(bytes / (1024.0 * 1024.0)) + " " + unitMb
    }

    private fun oneDecimal(value: Double): String = String.format(Locale.ROOT, "%.1f", value)

    /** `10:20:30.123` in [timeZone]; the raw value if it cannot be parsed. */
    fun formatUtcTime(ts: String, timeZone: TimeZone = TimeZone.getDefault()): String {
        val date = try {
            isoUtcFormat.get()!!.parse(ts)
        } catch (_: Exception) {
            null
        } ?: return ts
        val localFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
        localFormat.timeZone = timeZone
        return localFormat.format(date)
    }

    /**
     * `HH:mm:ss.SSS` taken out of a `YYYY-MM-DDTHH:MM:SS.SSS±HH:MM` local
     * timestamp without parsing; null when the value has another shape.
     */
    fun shortLocalTime(tsLocal: String): String? {
        if (tsLocal.length < 23 || tsLocal[10] != 'T') return null
        val candidate = tsLocal.substring(11, 23)
        if (candidate[2] != ':' || candidate[5] != ':' || candidate[8] != '.') return null
        return candidate
    }

    /** The local time of a row, or the UTC timestamp formatted into [timeZone] as a fallback. */
    fun displayTime(record: LogRecord, timeZone: TimeZone = TimeZone.getDefault()): String =
        shortLocalTime(record.tsLocal) ?: formatUtcTime(record.ts, timeZone)

    fun flatValue(value: Any?): String = value?.toString()
        ?.replace('\r', ' ')
        ?.replace('\n', ' ')
        ?.replace('\t', ' ')
        ?: "null"

    /** The event, timing, ids, context pairs and error summary of one row. */
    fun contextLine(record: LogRecord): String {
        val parts = ArrayList<String>(record.fields.size + 6)
        if (record.event.isNotEmpty() && record.event != LogEvents.LOG_MESSAGE) {
            parts.add("event=" + record.event)
        }
        record.durationMs?.let { parts.add("duration_ms=" + it) }
        record.result?.takeIf { it.isNotEmpty() }?.let { parts.add("result=" + it) }
        // The row already shows conn_id when present, so op_id is added here
        // to keep both ids visible.
        if (record.connId != null) record.opId?.let { parts.add("op_id=" + it) }
        record.errCode?.takeIf { it.isNotEmpty() }?.let { parts.add("err_code=" + it) }
        for ((key, value) in record.fields) parts.add(key + "=" + flatValue(value))
        val error = record.err ?: record.errType
        if (error != null) parts.add("err=" + error)
        return parts.joinToString("  ")
    }
}
