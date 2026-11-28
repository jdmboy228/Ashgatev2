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
    private lateinit var filterCategory: TextView

    /** null means «Все». */
    private var levelFilter: LogLevel? = null
    private var categoryFilter: LogCategory? = null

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
        filterCategory = findViewById(R.id.filter_category)
        list = findViewById(R.id.list)
        val empty = findViewById<TextView>(R.id.empty)

        Fonts.set(Fonts.medium(this), sub, empty, findViewById(R.id.level_label))
        Fonts.set(Fonts.bold(this), levelValue)
        Fonts.set(Fonts.monoSemibold(this), filterLevel, filterCategory)
        Fonts.set(Fonts.extrabold(this), findViewById(R.id.export_text))
        Fonts.set(Fonts.semibold(this), findViewById(R.id.btn_clear))

        list.adapter = adapter
        list.emptyView = empty
        list.setOnItemClickListener { _, _, position, _ ->
            records.getOrNull(position)?.let(::showDetails)
        }

        findViewById<View>(R.id.level).onClick { pickLevel() }
        filterLevel.onClick { pickLevelFilter() }
        filterCategory.onClick { pickCategoryFilter() }
        findViewById<View>(R.id.btn_export).onClick { export() }
        findViewById<View>(R.id.btn_clear).onClick { confirmClear() }
        AppLog.d(LogCategory.UI, "logs screen opened")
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
        filterCategory.text = getString(
            R.string.logs_filter_category,
            categoryFilter?.name ?: getString(R.string.logs_filter_all),
        )
        val token = ++generation
        val level = levelFilter
        val category = categoryFilter
        thread {
            val loaded = AppLog.readRecent(MAX_RECORDS, exactLevel = level, category = category)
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
                    LogCategory.UI,
                    "log filter changed",
                    mapOf("filter" to "level", "value" to (chosen?.shortName ?: "all")),
                )
                reload()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun pickCategoryFilter() {
        val categories = LogCategory.entries
        val items = ArrayList<CharSequence>(categories.size + 1)
        items.add(getString(R.string.logs_filter_all))
        for (category in categories) items.add(category.name)
        val checked = categoryFilter?.let { it.ordinal + 1 } ?: 0
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_filter_category_title)
            .setSingleChoiceItems(items.toTypedArray(), checked) { dialog, which ->
                dialog.dismiss()
                val chosen = if (which == 0) null else categories[which - 1]
                if (chosen == categoryFilter) return@setSingleChoiceItems
                categoryFilter = chosen
                AppLog.d(
                    LogCategory.UI,
                    "log filter changed",
                    mapOf("filter" to "category", "value" to (chosen?.name ?: "all")),
                )
                reload()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /** Builds the archive off the main thread and opens the share sheet. */
    private fun export() {
        AppLog.i(LogCategory.UI, "export logs clicked")
        thread {
            try {
                val file = LogExporter.exportZip(this)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    share(file)
                }
            } catch (e: Exception) {
                AppLog.e(LogCategory.UI, "log export failed", throwable = e)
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
            putExtra(Intent.EXTRA_SUBJECT, getString(R.string.logs_share_subject, AppLog.sessionId))
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(send, getString(R.string.logs_share_title))
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            startActivity(chooser)
        } catch (e: ActivityNotFoundException) {
            AppLog.w(LogCategory.UI, "no app accepts the log archive", throwable = e)
            Toast.makeText(this, R.string.logs_share_unavailable, Toast.LENGTH_LONG).show()
        }
    }

    private fun confirmClear() {
        AppLog.i(LogCategory.UI, "dialog opened", mapOf("dialog" to "clear_logs"))
        AlertDialog.Builder(this)
            .setTitle(R.string.logs_clear_title)
            .setMessage(R.string.logs_clear_message)
            .setNegativeButton(R.string.cancel) { _, _ ->
                AppLog.i(LogCategory.UI, "dialog cancelled", mapOf("dialog" to "clear_logs"))
            }
            .setPositiveButton(R.string.logs_clear) { _, _ ->
                AppLog.i(LogCategory.UI, "dialog confirmed", mapOf("dialog" to "clear_logs"))
                clearLogs()
            }
            .setOnCancelListener {
                AppLog.i(
                    LogCategory.UI,
                    "dialog cancelled",
                    mapOf("dialog" to "clear_logs", "source" to "touch_outside_or_back"),
                )
            }
            .setOnDismissListener {
                AppLog.d(LogCategory.UI, "dialog dismissed", mapOf("dialog" to "clear_logs"))
            }
            .show()
    }

    private fun clearLogs() {
        thread {
            AppLog.clearLogs()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                reload()
                Toast.makeText(this, R.string.logs_cleared, Toast.LENGTH_SHORT).show()
            }
        }
    }

    /** Full record in a scrollable dialog: everything the row had to shorten. */
    private fun showDetails(record: LogRecord) {
        val text = StringBuilder()
        text.append(getString(R.string.logs_detail_time, record.ts)).append('\n')
        text.append(getString(R.string.logs_detail_level, record.level.shortName)).append('\n')
        text.append(getString(R.string.logs_detail_category, record.category.name)).append('\n')
        text.append(getString(R.string.logs_detail_thread, record.thread)).append('\n')
        text.append(getString(R.string.logs_detail_session, record.sessionId))
        record.connectionId?.let { text.append('\n').append(getString(R.string.logs_detail_connection, it)) }
        text.append("\n\n").append(getString(R.string.logs_detail_message, record.message))
        if (record.context.isNotEmpty()) {
            text.append("\n\n").append(getString(R.string.logs_detail_context))
            for ((key, value) in record.context) {
                text.append('\n').append("  ").append(key).append(" = ").append(value ?: "null")
            }
        }
        if (record.errorType != null || record.errorMessage != null || record.errorStack != null) {
            text.append("\n\n").append(getString(R.string.logs_detail_error))
            record.errorType?.let { text.append('\n').append(it) }
            record.errorMessage?.let { text.append('\n').append(it) }
            record.errorStack?.let { text.append("\n\n").append(it) }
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

    private fun levelColor(level: LogLevel): Int = getColor(
        when (level) {
            LogLevel.ERROR -> R.color.ag_error
            LogLevel.WARN -> R.color.ag_accent
            LogLevel.INFO -> R.color.ag_success
            LogLevel.DEBUG, LogLevel.VERBOSE -> R.color.ag_text2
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

    /** The context pairs and the error summary of one row, or an empty string. */
    private fun contextLine(record: LogRecord): String {
        val parts = ArrayList<String>(record.context.size + 1)
        for ((key, value) in record.context) parts.add(key + "=" + (value ?: "null"))
        val error = record.errorMessage ?: record.errorType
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
                text = formatTime(record.ts)
                typeface = Fonts.mono(context)
            }
            view.findViewById<TextView>(R.id.level).apply {
                text = record.level.shortName
                typeface = Fonts.monoSemibold(context)
                setTextColor(levelColor(record.level))
                background = badge(record.level)
            }
            view.findViewById<TextView>(R.id.category).apply {
                text = record.category.name
                typeface = Fonts.monoSemibold(context)
            }
            view.findViewById<TextView>(R.id.cid).apply {
                text = record.connectionId ?: ""
                visibility = if (record.connectionId != null) View.VISIBLE else View.GONE
                typeface = Fonts.mono(context)
            }
            view.findViewById<TextView>(R.id.message).apply {
                text = record.message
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
