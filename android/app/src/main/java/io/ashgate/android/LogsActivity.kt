package io.ashgate.android

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import kotlin.concurrent.thread

/**
 * The log screen: the stored level, two filters, the newest records, the
 * archive export and clearing.
 *
 * Records are read on a background thread ([AppLog.readRecent] flushes the
 * writer first); the list itself is refreshed in [onResume], after a filter or
 * level change, and after the logs are cleared.
 */
class LogsActivity : Activity() {
    private companion object {
        const val MAX_RECORDS = 500
    }

    private lateinit var list: ListView
    private lateinit var sub: TextView
    private lateinit var levelValue: TextView
    private lateinit var filterLevel: TextView
    private lateinit var filterComponent: TextView

    /** null means «Все». */
    private var levelFilter: LogLevel? = null
    private var componentFilter: LogComponent? = null

    private var records: List<LogRecord> = emptyList()

    /** Grows on every reload, so a slow earlier read cannot replace a newer one. */
    private var generation = 0

    private val adapter = Adapter()

    /** The records store UTC; the rows show the phone's time. Main thread only. */
    private val isoFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
        isLenient = false
    }
    private val timeFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    /** One rounded background per level, shared by the rows. */
    private val badges = HashMap<LogLevel, GradientDrawable>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_logs)
        findViewById<View>(R.id.back).onClick { finish() }
        findViewById<TextView>(R.id.title).apply { setText(R.string.logs); typeface = Fonts.extrabold(context) }
        sub = findViewById(R.id.sub)
        levelValue = findViewById(R.id.level_value)
        filterLevel = findViewById(R.id.filter_level)
        filterComponent = findViewById(R.id.filter_category)
        list = findViewById(R.id.list)
        val empty = findViewById<TextView>(R.id.empty)

        Fonts.set(Fonts.medium(this), sub, empty, findViewById(R.id.level_label))
        Fonts.set(Fonts.bold(this), levelValue)
        Fonts.set(Fonts.monoSemibold(this), filterLevel, filterComponent)
        Fonts.set(Fonts.extrabold(this), findViewById(R.id.export_text))
        Fonts.set(Fonts.semibold(this), findViewById(R.id.btn_clear))

        list.adapter = adapter
        list.emptyView = empty
        list.setOnItemClickListener { _, _, position, _ ->
            records.getOrNull(position)?.let(::showDetails)
        }

        findViewById<View>(R.id.level).onClick { pickLevel() }
        filterLevel.onClick { pickLevelFilter() }
        filterComponent.onClick { pickComponentFilter() }
        findViewById<View>(R.id.btn_export).onClick { export() }
        findViewById<View>(R.id.btn_clear).onClick { confirmClear() }
        AppLog.d(
            LogComponent.UI,
            LogEvents.UI_WINDOW_OPEN,
            "logs screen opened",
            mapOf("page" to "logs"),
        )
    }

    override fun onResume() {
        super.onResume()
        reload()
    }

    /** Reads the newest records that match the filters and updates the header. */
    private fun reload() {
        levelValue.text = AppLog.minLevel.shortName
        filterLevel.text = getString(
            R.string.logs_filter_level,
            levelFilter?.shortName ?: getString(R.string.logs_filter_all),
        )
        filterComponent.text = getString(
            R.string.logs_filter_component,
            componentFilter?.wireName ?: getString(R.string.logs_filter_all),
        )
        val token = ++generation
        val level = levelFilter
        val component = componentFilter
        thread {
            val loaded = AppLog.readRecent(MAX_RECORDS, exactLevel = level, component = component?.wireName)
            val size = AppLog.store()?.totalSizeBytes() ?: 0L
            runOnUiThread {
                if (isFinishing || isDestroyed || token != generation) return@runOnUiThread
                records = loaded
                adapter.notifyDataSetChanged()
                showStats(loaded.size, size)
            }
        }
    }

    private fun showStats(count: Int, bytes: Long) {
        val countText = RuPlural.pick(resources.getStringArray(R.array.logs_records), count).format(count)
        sub.text = getString(R.string.logs_sub, countText, formatSize(bytes))
    }

    /** «512 Б», «12,0 КБ», «3,4 МБ»: one decimal from a kilobyte up. */
    private fun formatSize(bytes: Long): String = when {
        bytes < 1024L -> bytes.toString() + " " + getString(R.string.logs_unit_b)
        bytes < 1024L * 1024L -> oneDecimal(bytes / 1024.0) + " " + getString(R.string.logs_unit_kb)
        else -> oneDecimal(bytes / (1024.0 * 1024.0)) + " " + getString(R.string.logs_unit_mb)
    }

    private fun oneDecimal(value: Double): String = String.format(Locale.ROOT, "%.1f", value)

    /** The stored minimum level; [AppLog.setMinLevel] saves it and records the change. */
    private fun pickLevel() {
        val levels = LogLevel.entries
        val names = Array<CharSequence>(levels.size) { levels[it].shortName }
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_level_label)
            .setSingleChoiceItems(names, AppLog.minLevel.ordinal) { dialog, which ->
                dialog.dismiss()
                val chosen = levels[which]
                if (chosen == AppLog.minLevel) return@setSingleChoiceItems
                AppLog.setMinLevel(this, chosen)
                reload()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun pickLevelFilter() {
        val levels = LogLevel.entries
        val items = ArrayList<CharSequence>(levels.size + 1)
        items.add(getString(R.string.logs_filter_all))
        for (level in levels) items.add(level.shortName)
        val checked = levelFilter?.let { it.ordinal + 1 } ?: 0
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_filter_level_title)
            .setSingleChoiceItems(items.toTypedArray(), checked) { dialog, which ->
                dialog.dismiss()
                val chosen = if (which == 0) null else levels[which - 1]
                if (chosen == levelFilter) return@setSingleChoiceItems
                levelFilter = chosen
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_FILTER_CHANGE,
                    "log filter changed",
                    mapOf(
                        "list" to "logs",
                        "filter" to "level",
                        "value" to (chosen?.shortName ?: "all"),
                    ),
                )
                reload()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun pickComponentFilter() {
        val components = LogComponent.entries
        val items = ArrayList<CharSequence>(components.size + 1)
        items.add(getString(R.string.logs_filter_all))
        for (component in components) items.add(component.wireName)
        val checked = componentFilter?.let { it.ordinal + 1 } ?: 0
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_filter_component_title)
            .setSingleChoiceItems(items.toTypedArray(), checked) { dialog, which ->
                dialog.dismiss()
                val chosen = if (which == 0) null else components[which - 1]
                if (chosen == componentFilter) return@setSingleChoiceItems
                componentFilter = chosen
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_FILTER_CHANGE,
                    "log filter changed",
                    mapOf(
                        "list" to "logs",
                        "filter" to "component",
                        "value" to (chosen?.wireName ?: "all"),
                    ),
                )
                reload()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /** Builds the archive off the main thread and opens the share sheet. */
    private fun export() {
        val opId = AppLog.newId()
        AppLog.d(
            LogComponent.UI,
            LogEvents.UI_BUTTON_CLICK,
            "export logs clicked",
            mapOf("button" to "export", "page" to "logs"),
            opId = opId,
        )
        thread {
            try {
                val file = LogExporter.exportZip(this, opId)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    share(file)
                }
            } catch (e: Exception) {
                AppLog.e(
                    LogComponent.UI,
                    LogEvents.UI_ERROR_UNHANDLED,
                    "log export failed",
                    throwable = e,
                    opId = opId,
                )
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    Toast.makeText(this, R.string.logs_export_failed, Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun share(file: File) {
        val uri = LogExporter.shareUri(this, file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, getString(R.string.logs_share_subject, AppLog.runId))
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(send, getString(R.string.logs_share_title))
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            startActivity(chooser)
        } catch (e: ActivityNotFoundException) {
            AppLog.w(
                LogComponent.UI,
                LogEvents.UI_ERROR_UNHANDLED,
                "no app accepts the log archive",
                throwable = e,
            )
            Toast.makeText(this, R.string.logs_share_unavailable, Toast.LENGTH_LONG).show()
        }
    }

    private fun confirmClear() {
        AppLog.d(
            LogComponent.UI,
            LogEvents.UI_DIALOG_OPEN,
            "clear logs dialog opened",
            mapOf("dialog" to "clear_logs", "page" to "logs"),
        )
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_clear_title)
            .setMessage(R.string.logs_clear_message)
            .setNegativeButton(R.string.cancel) { _, _ ->
                logDialogClose("cancelled")
            }
            .setPositiveButton(R.string.logs_clear) { _, _ ->
                logDialogClose("confirmed")
                clearLogs()
            }
            .setOnCancelListener {
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "clear logs dialog closed",
                    fields = mapOf(
                        "dialog" to "clear_logs",
                        "trigger" to "touch_outside_or_back",
                    ),
                    result = "cancelled",
                )
            }
            .show()
    }

    private fun logDialogClose(result: String) {
        AppLog.d(
            LogComponent.UI,
            LogEvents.UI_DIALOG_CLOSE,
            "clear logs dialog closed",
            fields = mapOf("dialog" to "clear_logs"),
            result = result,
        )
    }

    private fun clearLogs() {
        thread {
            val op = AppLog.startOp(LogComponent.DIAG, "log.clear", "clear logs")
            // clearLogs writes `log.clear.end` into the fresh file itself, so
            // op.end() must not be called again.
            AppLog.clearLogs(op.id)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                reload()
                Toast.makeText(this, R.string.logs_cleared, Toast.LENGTH_SHORT).show()
            }
        }
    }

    /** Full record in a scrollable dialog: every Schema v1 field the row had to shorten. */
    private fun showDetails(record: LogRecord) {
        val text = StringBuilder()
        appendLine(text, getString(R.string.logs_detail_time, record.ts))
        if (record.tsLocal.isNotEmpty() && record.tsLocal != record.ts) {
            appendLine(text, getString(R.string.logs_detail_ts_local, record.tsLocal))
        }
        appendLine(text, getString(R.string.logs_detail_level, record.level.shortName))
        if (record.event.isNotEmpty()) {
            appendLine(text, getString(R.string.logs_detail_event, record.event))
        }
        appendLine(text, getString(R.string.logs_detail_component, record.component))
        appendLine(text, getString(R.string.logs_detail_run_id, record.runId))
        if (record.pid > 0) appendLine(text, getString(R.string.logs_detail_pid, record.pid))
        record.opId?.takeIf { it.isNotEmpty() }
            ?.let { appendLine(text, getString(R.string.logs_detail_op_id, it)) }
        record.parentId?.takeIf { it.isNotEmpty() }
            ?.let { appendLine(text, getString(R.string.logs_detail_parent_id, it)) }
        record.connId?.takeIf { it.isNotEmpty() }
            ?.let { appendLine(text, getString(R.string.logs_detail_connection, it)) }
        record.thread?.takeIf { it.isNotEmpty() }
            ?.let { appendLine(text, getString(R.string.logs_detail_thread, it)) }
        record.durationMs?.let { appendLine(text, getString(R.string.logs_detail_duration, it)) }
        record.result?.takeIf { it.isNotEmpty() }
            ?.let { appendLine(text, getString(R.string.logs_detail_result, it)) }
        text.append("\n\n").append(getString(R.string.logs_detail_message, record.msg))
        if (record.fields.isNotEmpty()) {
            text.append("\n\n").append(getString(R.string.logs_detail_context))
            for ((key, value) in record.fields) {
                text.append('\n').append("  ").append(key).append(" = ").append(flatValue(value))
            }
        }
        val hasError = record.errType != null || record.err != null || record.errCode != null ||
            record.errChain?.isNotEmpty() == true || record.stack != null
        if (hasError) {
            text.append("\n\n").append(getString(R.string.logs_detail_error))
            record.errType?.takeIf { it.isNotEmpty() }
                ?.let { text.append('\n').append(getString(R.string.logs_detail_err_type, it)) }
            record.err?.takeIf { it.isNotEmpty() }?.let { text.append('\n').append(it) }
            record.errCode?.takeIf { it.isNotEmpty() }
                ?.let { text.append('\n').append(getString(R.string.logs_detail_err_code, it)) }
            record.errChain?.takeIf { it.isNotEmpty() }?.let { chain ->
                text.append('\n').append(getString(R.string.logs_detail_err_chain))
                for (item in chain) text.append("\n  ").append(item)
            }
            record.stack?.takeIf { it.isNotEmpty() }?.let { text.append("\n\n").append(it) }
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.logs_detail_title)
            .setMessage(text)
            .setPositiveButton(R.string.logs_close, null)
            .create()
        dialog.show()
        dialog.findViewById<TextView>(android.R.id.message)?.let { message ->
            message.typeface = Fonts.mono(this)
            message.textSize = 12f
        }
    }

    private fun appendLine(text: StringBuilder, line: String) {
        if (text.isNotEmpty()) text.append('\n')
        text.append(line)
    }

    private fun levelColor(level: LogLevel): Int = getColor(
        when (level) {
            LogLevel.ERROR -> R.color.ag_error
            LogLevel.WARN -> R.color.ag_accent
            LogLevel.INFO -> R.color.ag_success
            LogLevel.DEBUG -> R.color.ag_text2
        },
    )

    /** A faint tint of the level color behind its name. */
    private fun badge(level: LogLevel): GradientDrawable = badges.getOrPut(level) {
        val color = levelColor(level)
        GradientDrawable().apply {
            cornerRadius = 3f * resources.displayMetrics.density
            setColor(Color.argb(32, Color.red(color), Color.green(color), Color.blue(color)))
        }
    }

    /** `10:20:30.123` in the phone's time zone; the raw value if it cannot be parsed. */
    private fun formatTime(ts: String): String {
        val date = try {
            isoFormat.parse(ts)
        } catch (_: Exception) {
            null
        }
        return if (date == null) ts else timeFormat.format(date)
    }

    /**
     * `HH:mm:ss.SSS` taken out of a `YYYY-MM-DDTHH:MM:SS.SSS±HH:MM` local
     * timestamp without parsing; null when the value has another shape.
     */
    private fun shortLocalTime(tsLocal: String): String? {
        if (tsLocal.length < 23 || tsLocal[10] != 'T') return null
        val candidate = tsLocal.substring(11, 23)
        if (candidate[2] != ':' || candidate[5] != ':' || candidate[8] != '.') return null
        return candidate
    }

    /** The local time of a row, or the UTC timestamp as a fallback. */
    private fun displayTime(record: LogRecord): String =
        shortLocalTime(record.tsLocal) ?: formatTime(record.ts)

    private fun flatValue(value: Any?): String = value?.toString()
        ?.replace('\r', ' ')
        ?.replace('\n', ' ')
        ?.replace('\t', ' ')
        ?: "null"

    /** The event, timing, ids, context pairs and error summary of one row. */
    private fun contextLine(record: LogRecord): String {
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

    private inner class Adapter : BaseAdapter() {
        override fun getCount() = records.size

        override fun getItem(position: Int) = records[position]

        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val view = convertView ?: layoutInflater.inflate(R.layout.log_row, parent, false)
            val record = records[position]
            view.findViewById<View>(R.id.divider).visibility = if (position == 0) View.GONE else View.VISIBLE
            view.findViewById<TextView>(R.id.time).apply {
                text = displayTime(record)
                typeface = Fonts.mono(context)
            }
            view.findViewById<TextView>(R.id.level).apply {
                text = record.level.shortName
                typeface = Fonts.monoSemibold(context)
                setTextColor(levelColor(record.level))
                background = badge(record.level)
            }
            view.findViewById<TextView>(R.id.category).apply {
                text = record.component
                typeface = Fonts.monoSemibold(context)
            }
            val correlationId = record.connId ?: record.opId ?: ""
            view.findViewById<TextView>(R.id.cid).apply {
                text = correlationId
                visibility = if (correlationId.isNotEmpty()) View.VISIBLE else View.GONE
                typeface = Fonts.mono(context)
            }
            view.findViewById<TextView>(R.id.message).apply {
                text = record.msg
                typeface = Fonts.medium(context)
            }
            val details = contextLine(record)
            view.findViewById<TextView>(R.id.ctx).apply {
                text = details
                visibility = if (details.isEmpty()) View.GONE else View.VISIBLE
                typeface = Fonts.mono(context)
            }
            return view
        }
    }
}
