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
import java.util.TimeZone
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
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

    private class LogRow(val record: LogRecord, timeZone: TimeZone) {
        val time = LogDisplayFormatter.displayTime(record, timeZone)
        val correlationId = record.connId ?: record.opId.orEmpty()
        val details = LogDisplayFormatter.contextLine(record)
    }

    private var records: List<LogRow> = emptyList()

    /** Grows on every reload, so a slow earlier read cannot replace a newer one. */
    private val reloadGen = AtomicLong()
    @Volatile private var stopped = true
    private val reloadExecutor = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue<Runnable>(1),
        ThreadPoolExecutor.DiscardOldestPolicy(),
    )
    private var exporting = false

    private val adapter = Adapter()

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
            records.getOrNull(position)?.record?.let(::showDetails)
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
        stopped = false
        reload()
    }

    override fun onStop() {
        stopped = true
        reloadGen.incrementAndGet()
        reloadExecutor.queue.clear()
        super.onStop()
    }

    override fun onDestroy() {
        reloadExecutor.shutdownNow()
        super.onDestroy()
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
        if (stopped) return
        val gen = reloadGen.incrementAndGet()
        val cancelled = { gen != reloadGen.get() || stopped }
        val level = levelFilter
        val component = componentFilter
        reloadExecutor.execute {
            if (cancelled()) return@execute
            val loaded = AppLog.readRecent(
                MAX_RECORDS, exactLevel = level, component = component?.wireName, isCancelled = cancelled,
            )
            if (cancelled()) return@execute
            val timeZone = TimeZone.getDefault()
            val rows = loaded.map {
                if (cancelled()) return@execute
                LogRow(it, timeZone)
            }
            val size = AppLog.store()?.totalSizeBytes() ?: 0L
            runOnUiThread {
                if (isFinishing || isDestroyed || cancelled()) return@runOnUiThread
                records = rows
                adapter.notifyDataSetChanged()
                showStats(rows.size, size)
            }
        }
    }

    private fun showStats(count: Int, bytes: Long) {
        val countText = RuPlural.pick(resources.getStringArray(R.array.logs_records), count).format(count)
        sub.text = getString(R.string.logs_sub, countText, formatSize(bytes))
    }

    /** «512 Б», «12,0 КБ», «3,4 МБ»: one decimal from a kilobyte up. */
    private fun formatSize(bytes: Long): String = LogDisplayFormatter.formatSize(
        bytes = bytes,
        unitB = getString(R.string.logs_unit_b),
        unitKb = getString(R.string.logs_unit_kb),
        unitMb = getString(R.string.logs_unit_mb),
    )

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
        if (exporting) return
        exporting = true
        val button = findViewById<View>(R.id.btn_export)
        button.isEnabled = false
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
            } finally {
                runOnUiThread {
                    exporting = false
                    if (!isDestroyed) button.isEnabled = true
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
                text.append('\n').append("  ").append(key).append(" = ").append(LogDisplayFormatter.flatValue(value))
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

    private class ViewHolder(view: View) {
        val divider = view.findViewById<View>(R.id.divider)
        val time = view.findViewById<TextView>(R.id.time)
        val level = view.findViewById<TextView>(R.id.level)
        val category = view.findViewById<TextView>(R.id.category)
        val cid = view.findViewById<TextView>(R.id.cid)
        val message = view.findViewById<TextView>(R.id.message)
        val details = view.findViewById<TextView>(R.id.ctx)
        val badge = GradientDrawable().apply {
            cornerRadius = 3f * view.resources.displayMetrics.density
        }

        init {
            Fonts.set(Fonts.mono(view.context), time, cid, details)
            Fonts.set(Fonts.monoSemibold(view.context), level, category)
            message.typeface = Fonts.medium(view.context)
            level.background = badge
        }
    }

    private inner class Adapter : BaseAdapter() {
        override fun getCount() = records.size

        override fun getItem(position: Int) = records[position]

        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val view = convertView ?: layoutInflater.inflate(R.layout.log_row, parent, false).also {
                it.tag = ViewHolder(it)
            }
            val holder = view.tag as ViewHolder
            val row = records[position]
            val record = row.record
            holder.divider.visibility = if (position == 0) View.GONE else View.VISIBLE
            holder.time.text = row.time
            holder.level.text = record.level.shortName
            val color = levelColor(record.level)
            holder.level.setTextColor(color)
            holder.badge.setColor(Color.argb(32, Color.red(color), Color.green(color), Color.blue(color)))
            holder.category.text = record.component
            holder.cid.text = row.correlationId
            holder.cid.visibility = if (row.correlationId.isEmpty()) View.GONE else View.VISIBLE
            holder.message.text = record.msg
            holder.details.text = row.details
            holder.details.visibility = if (row.details.isEmpty()) View.GONE else View.VISIBLE
            return view
        }
    }
}
