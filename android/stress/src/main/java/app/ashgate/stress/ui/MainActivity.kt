package app.ashgate.stress.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import app.ashgate.stress.R
import app.ashgate.stress.data.BaselineStore
import app.ashgate.stress.data.ReportExporter
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.NetworkKind
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.security.ReportSanitizer
import app.ashgate.stress.service.NetworkMonitor
import app.ashgate.stress.service.NetworkState
import app.ashgate.stress.service.StressService

/**
 * Single-screen controller for Ashgate Stress: displays network/VPN/baseline status,
 * missing-baseline warning, RU-routing explanation, action controls, expandable 7-check
 * PASS/FAIL summary, sanitized JSON/TXT export, and live Moscow-time log.
 */
class MainActivity : Activity() {

    private lateinit var tvVersion: TextView
    private lateinit var tvNetworkStatus: TextView
    private lateinit var tvVpnBadge: TextView
    private lateinit var tvPrivateDnsBadge: TextView
    private lateinit var tvBaselineStatus: TextView
    private lateinit var tvPhase: TextView
    private lateinit var layoutMissingBaseline: View
    private lateinit var btnCaptureBaselineBanner: Button
    private lateinit var btnBaseline: Button
    private lateinit var btnQuickCheck: Button
    private lateinit var btnFullStress: Button
    private lateinit var btnStop: Button
    private lateinit var btnToggleOptions: Button
    private lateinit var layoutOptions: View
    private lateinit var etCustomDnsDomain: EditText
    private lateinit var etWindowSec: EditText
    private lateinit var cbStrictKillSwitch: CheckBox
    private lateinit var btnClearBaseline: Button
    private lateinit var layoutResultsContainer: LinearLayout
    private lateinit var btnExportJson: Button
    private lateinit var btnExportTxt: Button
    private lateinit var btnCopyTxt: Button
    private lateinit var btnClearLog: Button
    private lateinit var tvLogOutput: TextView

    private lateinit var baselineStore: BaselineStore
    private lateinit var networkMonitor: NetworkMonitor

    private val expandedChecks = mutableSetOf<CheckId>()
    private val rowViews = LinkedHashMap<CheckId, RowViewHolder>()
    private var optionsExpanded = false

    private data class RowViewHolder(
        val root: View,
        val badge: TextView,
        val title: TextView,
        val headline: TextView,
        val details: TextView
    )

    private val netListener: (NetworkState) -> Unit = { state ->
        runOnUiThread { renderNetworkAndBaseline(state) }
    }

    private val serviceListener: (StressService.UiState) -> Unit = { uiState ->
        runOnUiThread { renderServiceState(uiState) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        baselineStore = BaselineStore(this)
        networkMonitor = NetworkMonitor(this)

        bindViews()
        setupRows()
        setupClickListeners()
        requestNotificationPermissionIfNeeded()

        tvVersion.text = readVersionLabel()
        renderNetworkAndBaseline(networkMonitor.snapshot())
        renderServiceState(StressService.currentState())
    }

    override fun onStart() {
        super.onStart()
        networkMonitor.addListener(netListener)
        networkMonitor.start()
        StressService.addListener(serviceListener)
        renderNetworkAndBaseline(networkMonitor.snapshot())
        renderServiceState(StressService.currentState())
    }

    override fun onStop() {
        StressService.removeListener(serviceListener)
        networkMonitor.removeListener(netListener)
        networkMonitor.stop()
        super.onStop()
    }

    private fun bindViews() {
        tvVersion = findViewById(R.id.tvVersion)
        tvNetworkStatus = findViewById(R.id.tvNetworkStatus)
        tvVpnBadge = findViewById(R.id.tvVpnBadge)
        tvPrivateDnsBadge = findViewById(R.id.tvPrivateDnsBadge)
        tvBaselineStatus = findViewById(R.id.tvBaselineStatus)
        tvPhase = findViewById(R.id.tvPhase)
        layoutMissingBaseline = findViewById(R.id.layoutMissingBaseline)
        btnCaptureBaselineBanner = findViewById(R.id.btnCaptureBaselineBanner)
        btnBaseline = findViewById(R.id.btnBaseline)
        btnQuickCheck = findViewById(R.id.btnQuickCheck)
        btnFullStress = findViewById(R.id.btnFullStress)
        btnStop = findViewById(R.id.btnStop)
        btnToggleOptions = findViewById(R.id.btnToggleOptions)
        layoutOptions = findViewById(R.id.layoutOptions)
        etCustomDnsDomain = findViewById(R.id.etCustomDnsDomain)
        etWindowSec = findViewById(R.id.etWindowSec)
        cbStrictKillSwitch = findViewById(R.id.cbStrictKillSwitch)
        btnClearBaseline = findViewById(R.id.btnClearBaseline)
        layoutResultsContainer = findViewById(R.id.layoutResultsContainer)
        btnExportJson = findViewById(R.id.btnExportJson)
        btnExportTxt = findViewById(R.id.btnExportTxt)
        btnCopyTxt = findViewById(R.id.btnCopyTxt)
        btnClearLog = findViewById(R.id.btnClearLog)
        tvLogOutput = findViewById(R.id.tvLogOutput)
    }

    private fun setupRows() {
        layoutResultsContainer.removeAllViews()
        rowViews.clear()
        val inflater = LayoutInflater.from(this)
        for (id in CheckId.entries) {
            val row = inflater.inflate(R.layout.item_check_row, layoutResultsContainer, false)
            val holder = RowViewHolder(
                root = row,
                badge = row.findViewById(R.id.tvRowBadge),
                title = row.findViewById(R.id.tvRowTitle),
                headline = row.findViewById(R.id.tvRowHeadline),
                details = row.findViewById(R.id.tvRowDetails)
            )
            holder.title.text = id.titleRu
            row.setOnClickListener {
                if (expandedChecks.contains(id)) {
                    expandedChecks.remove(id)
                } else {
                    expandedChecks.add(id)
                }
                renderServiceState(StressService.currentState())
            }
            layoutResultsContainer.addView(row)
            rowViews[id] = holder
        }
    }

    private fun setupClickListeners() {
        val startBaseline = View.OnClickListener {
            requestNotificationPermissionIfNeeded()
            StressService.runBaseline(this)
        }
        btnBaseline.setOnClickListener(startBaseline)
        btnCaptureBaselineBanner.setOnClickListener(startBaseline)

        btnQuickCheck.setOnClickListener {
            requestNotificationPermissionIfNeeded()
            val domain = etCustomDnsDomain.text?.toString().orEmpty().trim()
            StressService.runQuickCheck(this, customDnsEchoDomain = domain)
        }

        btnFullStress.setOnClickListener {
            requestNotificationPermissionIfNeeded()
            val domain = etCustomDnsDomain.text?.toString().orEmpty().trim()
            val sec = etWindowSec.text?.toString()?.trim()?.toIntOrNull()?.coerceIn(10, 300) ?: 45
            val strict = cbStrictKillSwitch.isChecked
            StressService.runFullStress(
                context = this,
                customDnsEchoDomain = domain,
                windowDurationSec = sec,
                strictKillSwitch = strict
            )
        }

        btnStop.setOnClickListener {
            StressService.stop(this)
        }

        btnToggleOptions.setOnClickListener {
            optionsExpanded = !optionsExpanded
            layoutOptions.visibility = if (optionsExpanded) View.VISIBLE else View.GONE
            btnToggleOptions.setText(
                if (optionsExpanded) R.string.options_toggle_hide else R.string.options_toggle_show
            )
        }

        btnClearBaseline.setOnClickListener {
            baselineStore.clearAll()
            renderNetworkAndBaseline(networkMonitor.snapshot())
            Toast.makeText(this, R.string.msg_baseline_cleared, Toast.LENGTH_SHORT).show()
        }

        btnExportJson.setOnClickListener { exportAndShare(ReportExporter.Format.JSON) }
        btnExportTxt.setOnClickListener { exportAndShare(ReportExporter.Format.TXT) }
        btnCopyTxt.setOnClickListener { copyTxtToClipboard() }
        btnClearLog.setOnClickListener { StressService.clearLogs() }
    }

    private fun renderNetworkAndBaseline(net: NetworkState) {
        val snap = baselineStore.loadSnapshot()
        val ipv6Suffix = if (net.physicalHasGlobalIpv6) " · IPv6" else ""
        val netText = if (net.hasNetwork) {
            "Сеть: ${net.networkKind.labelRu}$ipv6Suffix"
        } else {
            "Сеть: нет подключения"
        }
        tvNetworkStatus.text = netText

        tvVpnBadge.text = if (net.vpnActive) "VPN: ВКЛ" else "VPN: ВЫКЛ"
        val vpnColor = getColor(if (net.vpnActive) R.color.ag_success else R.color.ag_warn)
        tvVpnBadge.setTextColor(vpnColor)

        tvPrivateDnsBadge.text = if (net.privateDnsActive) "Private DNS: ВКЛ" else "Private DNS: ВЫКЛ"

        val wifiSaved = if (snap.hasProfileFor(NetworkKind.WIFI)) "готов" else "нет"
        val cellSaved = if (snap.hasProfileFor(NetworkKind.CELLULAR)) "готов" else "нет"
        val baselineText = "Эталоны · Wi-Fi: $wifiSaved · Мобильная: $cellSaved"
        tvBaselineStatus.text = baselineText

        val missingCurrent = net.hasNetwork && !snap.hasProfileFor(net.networkKind)
        layoutMissingBaseline.visibility = if (missingCurrent) View.VISIBLE else View.GONE
    }

    private fun renderServiceState(uiState: StressService.UiState) {
        renderNetworkAndBaseline(networkMonitor.latestCached())

        val running = uiState.isRunning
        btnBaseline.isEnabled = !running
        btnCaptureBaselineBanner.isEnabled = !running
        btnQuickCheck.isEnabled = !running
        btnFullStress.isEnabled = !running
        btnClearBaseline.isEnabled = !running
        btnStop.visibility = if (running) View.VISIBLE else View.GONE

        tvPhase.text = uiState.currentPhase

        for (id in CheckId.entries) {
            val holder = rowViews[id] ?: continue
            val result = uiState.results[id]
            bindCheckRow(holder, id, result)
        }

        if (uiState.logs.isEmpty()) {
            tvLogOutput.setText(R.string.log_empty_placeholder)
        } else {
            val tail = if (uiState.logs.size > 150) {
                uiState.logs.subList(uiState.logs.size - 150, uiState.logs.size)
            } else {
                uiState.logs
            }
            val text = buildString(tail.size * 64) {
                for (entry in tail) {
                    append(TimeFormat.formatMskShort(entry.timestampMs))
                    append(" [")
                    append(entry.level)
                    append("] ")
                    append(entry.message)
                    append('\n')
                }
            }
            tvLogOutput.text = text.trimEnd()
        }
    }

    private fun bindCheckRow(holder: RowViewHolder, id: CheckId, result: CheckResult?) {
        val status = result?.status ?: CheckStatus.PENDING
        val (badgeLabel, colorRes) = when (status) {
            CheckStatus.PASS -> "PASS" to R.color.ag_success
            CheckStatus.FAIL -> "FAIL" to R.color.ag_error
            CheckStatus.WARN -> "WARN" to R.color.ag_warn
            CheckStatus.SKIP -> "SKIP" to R.color.ag_skip
            CheckStatus.RUNNING -> "RUN" to R.color.ag_accent
            CheckStatus.PENDING -> "WAIT" to R.color.ag_skip
        }
        val color = getColor(colorRes)
        holder.badge.text = badgeLabel
        holder.badge.setTextColor(color)
        val bg = holder.badge.background?.mutate()
        if (bg is GradientDrawable) {
            bg.setColor((color and 0x00FFFFFF) or 0x24000000)
            holder.badge.background = bg
        }

        holder.headline.text = result?.headline ?: "Ожидание запуска"

        val expanded = expandedChecks.contains(id)
        if (expanded && result != null) {
            val detailsText = buildString {
                if (result.explanation.isNotBlank()) {
                    append(result.explanation)
                }
                for (sub in result.subChecks) {
                    if (isNotEmpty()) append('\n')
                    append("• [")
                    append(sub.status.name)
                    append("] ")
                    append(sub.name)
                    append(": ")
                    append(sub.summary)
                }
            }
            holder.details.text = detailsText
            holder.details.visibility = if (detailsText.isNotEmpty()) View.VISIBLE else View.GONE
        } else {
            holder.details.visibility = View.GONE
        }
    }

    private fun exportAndShare(format: ReportExporter.Format) {
        val report = StressService.currentState().lastReport
        if (report == null) {
            Toast.makeText(this, R.string.msg_no_report_yet, Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val exported = ReportExporter.exportReport(this, report, format)
            val subjectRes = if (format == ReportExporter.Format.JSON) {
                R.string.share_subject_json
            } else {
                R.string.share_subject_txt
            }
            val intent = ReportExporter.buildShareIntent(this, exported, getString(subjectRes))
            startActivity(intent)
        } catch (e: Exception) {
            val msg = "${getString(R.string.msg_export_failed)}: ${e.message ?: e::class.java.simpleName}"
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }
    }

    private fun copyTxtToClipboard() {
        val report = StressService.currentState().lastReport
        if (report == null) {
            Toast.makeText(this, R.string.msg_no_report_yet, Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val txt = ReportSanitizer.formatReportText(report)
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            cm.setPrimaryClip(ClipData.newPlainText("Ashgate Stress Report", txt))
            Toast.makeText(this, R.string.msg_copied_txt, Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            val msg = "${getString(R.string.msg_export_failed)}: ${e.message ?: e::class.java.simpleName}"
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF_PERMISSION)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun readVersionLabel(): String {
        return try {
            val v = packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
            "v$v"
        } catch (_: Exception) {
            "v0.1.0"
        }
    }

    companion object {
        private const val REQ_NOTIF_PERMISSION = 1001
    }
}
