package app.ashgate.stress.model

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Thread-safe, minSdk-24-compatible timestamp formatting for Moscow time (MSK, GMT+03:00)
 * and UTC. Uses [SimpleDateFormat] instead of `java.time.*` so no API 26+ desugaring is needed.
 */
object TimeFormat {
    private val mskZone: TimeZone = TimeZone.getTimeZone("GMT+03:00")
    private val utcZone: TimeZone = TimeZone.getTimeZone("UTC")

    private val mskHumanLocal = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS 'MSK'", Locale.US).apply {
                timeZone = mskZone
            }
    }

    private val mskShortLocal = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("HH:mm:ss.SSS 'MSK'", Locale.US).apply {
                timeZone = mskZone
            }
    }

    private val mskIsoLocal = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'+03:00'", Locale.US).apply {
                timeZone = mskZone
            }
    }

    private val utcIsoLocal = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                timeZone = utcZone
            }
    }

    /** Formats [epochMs] as `"2026-12-05 23:15:42.123 MSK"`. */
    fun formatMsk(epochMs: Long): String =
        requireNotNull(mskHumanLocal.get()).format(Date(epochMs))

    /** Formats [epochMs] as `"23:15:42.123 MSK"`. */
    fun formatMskShort(epochMs: Long): String =
        requireNotNull(mskShortLocal.get()).format(Date(epochMs))

    /** Formats [epochMs] as `"2026-12-05T23:15:42.123+03:00"`. */
    fun formatMskIso(epochMs: Long): String =
        requireNotNull(mskIsoLocal.get()).format(Date(epochMs))

    /** Formats [epochMs] as `"2026-12-05T20:15:42.123Z"`. */
    fun formatUtcIso(epochMs: Long): String =
        requireNotNull(utcIsoLocal.get()).format(Date(epochMs))
}
