package io.ashgate.android

import android.Manifest
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.TextView
import android.widget.Toast
import io.ashgate.android.TunnelService.State
import io.ashgate.mobile.Mobile
import org.json.JSONObject
import java.util.Locale
import kotlin.concurrent.thread

/** Status, the connect button, and the ways to the profiles and the app picker. */
class MainActivity : Activity() {
    private lateinit var glow: View
    private lateinit var dot: View
    private lateinit var status: TextView
    private lateinit var vpnDetails: TextView
    private lateinit var title: TextView
    private lateinit var sub: TextView
    private lateinit var profile: TextView
    private lateinit var apps: TextView
    private lateinit var toggleText: TextView

    /** Apps with a launcher icon, counted in the background; null until then. */
    private var appsTotal: Int? = null
    private var installedApps: Set<String>? = null

    /** A check before connecting that failed; shown until the next try. */
    private var notice: String? = null

    /** Color of the status word and dot now; state changes fade from it. */
    private var statusColor = 0
    private var colorAnim: ValueAnimator? = null

    /** The dot breathes while connecting. */
    private var pulse: ObjectAnimator? = null

    /** Between onStart and onStop: a late state callback must not start the pulse on a hidden screen. */
    private var visible = false

    /** The op of the tap that is waiting for the VPN consent dialog, so the connect record joins it. */
    private var pendingConnectOpId: String? = null

    @Volatile
    private var loading = false
    private var afterLoad: (() -> Unit)? = null

    private val onState: () -> Unit = { runOnUiThread { if (visible) showState(animate = true) } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        notice = savedInstanceState?.getString("notice")
        setContentView(R.layout.main)
        glow = findViewById(R.id.glow)
        dot = findViewById(R.id.dot)
        status = findViewById(R.id.status)
        vpnDetails = findViewById(R.id.vpn_details)
        Fonts.set(Fonts.medium(this), vpnDetails)
        title = findViewById(R.id.title)
        sub = findViewById(R.id.sub)
        profile = findViewById(R.id.profile)
        apps = findViewById(R.id.apps)
        toggleText = findViewById(R.id.toggle_text)

        Fonts.set(Fonts.monoSemibold(this), status)
        Fonts.set(Fonts.extrabold(this), title, toggleText)
        Fonts.set(Fonts.medium(this), sub, findViewById(R.id.label_profile), findViewById(R.id.label_apps),
            findViewById(R.id.label_russia), findViewById(R.id.label_logs))
        Fonts.set(Fonts.bold(this), profile, apps, findViewById(R.id.russia))
        findViewById<TextView>(R.id.logs_level)?.let { Fonts.set(Fonts.mono(this), it) }
        findViewById<TextView>(R.id.version).apply {
            typeface = Fonts.mono(this@MainActivity)
            val v = try {
                packageManager.getPackageInfo(packageName, 0).versionName
            } catch (e: Exception) {
                null
            }
            if (!v.isNullOrEmpty()) text = "v$v"
        }

        // Blur needs API 31, so the glow is a radial gradient fading out to its edge.
        glow.background = GradientDrawable().apply {
            gradientType = GradientDrawable.RADIAL_GRADIENT
            gradientRadius = 200 * resources.displayMetrics.density
            colors = intArrayOf(0x1A5FD38D, 0x0D5FD38D, 0x005FD38D)
        }

        // A quick second tap would connect twice or connect right after disconnecting.
        findViewById<View>(R.id.toggle).onClick {
            val action = if (TunnelService.state == State.OFF) "connect" else "disconnect"
            val opId = AppLog.newId()
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_BUTTON_CLICK,
                "toggle clicked",
                mapOf("button" to "toggle", "action" to action, "vpn_state" to TunnelService.state.name),
                opId = opId,
            )
            if (TunnelService.state == State.OFF) {
                connect(opId)
            } else {
                TunnelService.disconnect(this, opId, TunnelLogRules.USER_DISCONNECT)
            }
        }
        findViewById<View>(R.id.row_profile).onClick {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_BUTTON_CLICK,
                "navigate",
                mapOf("button" to "row_profile", "page" to "main"),
            )
            open(ProfilesActivity::class.java)
        }
        findViewById<View>(R.id.row_apps).onClick {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_BUTTON_CLICK,
                "navigate",
                mapOf("button" to "row_apps", "page" to "main"),
            )
            open(AppsActivity::class.java)
        }
        findViewById<View>(R.id.row_logs)?.onClick {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_BUTTON_CLICK,
                "navigate",
                mapOf("button" to "row_logs", "page" to "main"),
            )
            startActivity(Intent(this, LogsActivity::class.java))
        }
        if (savedInstanceState == null) {
            handleVlessIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleVlessIntent(intent)
    }

    private var linkGeneration = 0L
    private var linkDialog: AlertDialog? = null

    private fun handleVlessIntent(intent: Intent?) {
        val rawLink = VlessIntent.extractLink(intent?.action, intent?.dataString) ?: return
        val generation = ++linkGeneration
        linkDialog?.dismiss()
        linkDialog = null
        intent?.data = null
        val host = VlessIntent.displayHost(rawLink)
        AppLog.i(
            LogComponent.UI,
            LogEvents.LOG_MESSAGE,
            "vless intent received",
            mapOf("server" to LogSanitizer.maskServerAddr(host)),
        )
        thread {
            val parsed = try {
                JSONObject(Mobile.parseLink(rawLink))
            } catch (e: Exception) {
                val message = LogSanitizer.sanitizeText(
                    e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.qr_invalid),
                )
                AppLog.w(
                    LogComponent.UI,
                    LogEvents.LOG_MESSAGE,
                    "vless intent parse failed",
                    mapOf("server" to LogSanitizer.maskServerAddr(host)),
                    throwable = e,
                )
                runOnUiThread {
                    if (generation != linkGeneration || isFinishing || isDestroyed) return@runOnUiThread
                    showVlessImportError(message)
                }
                return@thread
            }
            val name = parsed.optString("name").ifBlank { host }
            val displayHost = host.ifBlank {
                val h = parsed.optString("host")
                val port = parsed.optInt("port", 0)
                if (h.isNotEmpty() && port > 0) "$h:$port" else h
            }
            runOnUiThread {
                if (generation != linkGeneration || isFinishing || isDestroyed) return@runOnUiThread
                showVlessImportConfirm(rawLink, name, displayHost)
            }
        }
    }

    private fun showVlessImportConfirm(rawLink: String, name: String, host: String) {
        AppLog.i(
            LogComponent.UI,
            LogEvents.UI_DIALOG_OPEN,
            "dialog opened",
            mapOf("dialog" to "vless_import", "server" to LogSanitizer.maskServerAddr(host)),
        )
        linkDialog = AlertDialog.Builder(this)
            .setTitle(R.string.vless_import_title)
            .setMessage(getString(R.string.vless_import_message, name, host))
            .setNegativeButton(R.string.cancel) { _, _ ->
                AppLog.i(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog cancelled",
                    mapOf("dialog" to "vless_import"),
                    result = "cancelled",
                )
            }
            .setPositiveButton(R.string.vless_import_confirm) { dialog, _ ->
                if (linkDialog !== dialog) return@setPositiveButton
                AppLog.i(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog confirmed",
                    mapOf("dialog" to "vless_import"),
                    result = "confirmed",
                )
                importVlessLink(rawLink)
            }
            .setOnCancelListener {
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog cancelled",
                    mapOf("dialog" to "vless_import", "trigger" to "touch_outside_or_back"),
                    result = "cancelled",
                )
            }
            .setOnDismissListener { if (linkDialog === it) linkDialog = null }
            .show()
    }

    private fun showVlessImportError(message: String) {
        linkDialog = AlertDialog.Builder(this)
            .setTitle(R.string.vless_import_error_title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .setOnDismissListener { if (linkDialog === it) linkDialog = null }
            .show()
    }

    private fun importVlessLink(rawLink: String) {
        val generation = linkGeneration
        val op = AppLog.startOp(LogComponent.UI, "ui.profile.import", "vless intent import")
        thread {
            try {
                if (!Store.usable(this)) {
                    val msg = getString(R.string.store_unavailable)
                    op.end(result = "error")
                    runOnUiThread {
                        if (generation != linkGeneration || isFinishing || isDestroyed) return@runOnUiThread
                        notice = msg
                        showState(animate = false)
                        showVlessImportError(msg)
                    }
                    return@thread
                }
                val res = ProfileImporter.importQr(this, rawLink, parentOp = op)
                op.end(fields = mapOf("count" to res.count))
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (notice == getString(R.string.need_profile) && Store.selected(this) != null) {
                        notice = null
                    }
                    // A confirmed import still updates the store if another link arrives.
                    if (!visible) return@runOnUiThread
                    showRows()
                    showState(animate = false)
                    if (generation != linkGeneration) return@runOnUiThread
                    Toast.makeText(this, getString(R.string.vless_import_done, res.firstName), Toast.LENGTH_SHORT).show()
                }
            } catch (e: Exception) {
                op.end(throwable = e)
                val msg = LogSanitizer.sanitizeText(
                    e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.qr_invalid),
                )
                runOnUiThread {
                    if (generation != linkGeneration || isFinishing || isDestroyed) return@runOnUiThread
                    showVlessImportError(msg)
                }
            }
        }
    }

    private fun open(screen: Class<out Activity>) {
        if (Store.isOpen) {
            startActivity(Intent(this, screen))
        } else {
            afterLoad = { startActivity(Intent(this, screen)) }
            loadInBackground()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("notice", notice)
    }

    override fun onStart() {
        super.onStart()
        visible = true
        TunnelService.listener = onState
        showRows()
        loadInBackground()
    }

    override fun onResume() {
        super.onResume()
        // Android VPN settings can change without a tunnel transition.
        showState(animate = false)
    }

    /** Opening the saved data (the Keystore) and listing the apps both take a moment. */
    private fun loadInBackground() {
        if (loading) return
        loading = true
        thread {
            val usable = Store.usable(this)
            // The same list the app picker shows, cached after the first scan.
            val installed = try {
                AppsActivity.installedPackages(this)
            } catch (e: Exception) {
                AppLog.e(
                    LogComponent.APP,
                    LogEvents.UI_ERROR_UNHANDLED,
                    "installed apps query failed",
                    throwable = e,
                    rateLimitKey = "installed_packages",
                )
                null
            }
            runOnUiThread {
                loading = false
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (installed != null) {
                    installedApps = installed
                    appsTotal = installed.size
                }
                val pending = afterLoad
                afterLoad = null
                val unavailable = getString(R.string.store_unavailable)
                if (!usable) {
                    AppLog.w(
                        LogComponent.CONFIG,
                        LogEvents.CONFIG_STORE_UNAVAILABLE,
                        "store unavailable",
                        rateLimitKey = "store_unavailable",
                    )
                    notice = unavailable
                } else {
                    // A notice whose cause was fixed elsewhere (a profile or apps picked) goes away.
                    if (notice == unavailable ||
                        notice == getString(R.string.need_profile) && Store.selected(this) != null ||
                        notice == getString(R.string.need_apps) && pickedAppsCount() > 0
                    ) {
                        notice = null
                    }
                    if (visible && Store.takeWiped(this)) {
                        AppLog.w(LogComponent.CONFIG, LogEvents.CONFIG_STORE_WIPED, "store wiped")
                        notice = getString(R.string.store_wiped)
                    }
                }
                if (!visible) return@runOnUiThread
                showRows()
                showState(animate = false)
                if (usable) pending?.invoke()
            }
        }
    }

    override fun onStop() {
        visible = false
        afterLoad = null
        // A newer main screen may already have put its own listener here.
        if (TunnelService.listener === onState) TunnelService.listener = null
        pulse?.cancel()
        pulse = null
        colorAnim?.cancel()
        colorAnim = null
        glow.animate().cancel()
        dot.alpha = 1f
        super.onStop()
    }

    override fun onDestroy() {
        linkDialog?.dismiss()
        linkDialog = null
        super.onDestroy()
    }

    private fun pickedAppsCount(): Int {
        if (!Store.isOpen) return 0
        val picked = Store.apps(this)
        val installed = installedApps ?: return picked.size
        return picked.count { it in installed }
    }

    private fun showRows() {
        showLogLevel()
        if (!Store.isOpen) return
        profile.text = Store.selected(this)?.optString("name") ?: getString(R.string.need_profile)
        val n = pickedAppsCount()
        apps.text = appsTotal?.let { getString(R.string.apps_of, n, it) } ?: n.toString()
    }

    /** The logs row shows the level the logger is set to; the settings screen changes it. */
    private fun showLogLevel() {
        findViewById<TextView>(R.id.logs_level)?.text = AppLog.minLevel.shortName
    }

    private fun showVpnDetails(details: VpnStatus) {
        val proxy = when (details.proxy) {
            ProxyStatus.STOPPED -> R.string.proxy_stopped
            ProxyStatus.STARTING -> R.string.proxy_starting
            ProxyStatus.RUNNING -> R.string.proxy_running
            ProxyStatus.CHECK_FAILED -> R.string.proxy_unverified
        }
        val alwaysOn = when (details.alwaysOn) {
            true -> R.string.always_on_enabled
            false -> R.string.always_on_disabled
            null -> R.string.always_on_unknown
        }
        val lockdown = when (details.lockdown) {
            Lockdown.ENABLED -> R.string.lockdown_enabled
            Lockdown.DISABLED -> R.string.lockdown_disabled
            Lockdown.UNKNOWN -> R.string.lockdown_unknown
        }
        vpnDetails.text = getString(
            R.string.vpn_summary,
            getString(if (details.interfaceUp) R.string.vpn_up else R.string.vpn_down),
            getString(proxy), getString(alwaysOn), getString(lockdown),
        )
    }

    private fun showState(animate: Boolean) {
        if (!visible) return
        val state = TunnelService.state
        val details = TunnelService.statusForUi(state)
        val failed = details.proxy == ProxyStatus.CHECK_FAILED
        vpnDetails.visibility = if (state == State.OFF) View.GONE else View.VISIBLE
        if (state != State.OFF) showVpnDetails(details)
        val word = getString(
            when (state) {
                State.OFF -> if (TunnelService.revoked) R.string.state_revoked else R.string.state_off
                State.STARTING -> R.string.state_starting
                State.ON -> if (failed) R.string.state_check_failed else R.string.state_on
                State.BLOCKED -> R.string.state_blocked
            },
        )
        swap(status, word.uppercase(Locale.forLanguageTag("ru")), null, animate)
        showStatusColor(
            getColor(
                when (state) {
                    State.OFF -> R.color.ag_text3
                    State.STARTING -> R.color.ag_text2
                    State.ON -> if (failed) R.color.ag_error else R.color.ag_success
                    State.BLOCKED -> R.color.ag_error
                },
            ),
            animate,
        )
        // Not when animations are off in the system settings: an endless animation would stay frozen.
        showPulse(
            visible && state == State.STARTING && (Build.VERSION.SDK_INT < 26 || ValueAnimator.areAnimatorsEnabled()),
        )
        showGlow(state == State.ON && !failed, animate)
        swap(
            title,
            getString(
                when (state) {
                    State.OFF -> R.string.title_off
                    State.STARTING -> R.string.title_starting
                    State.ON -> if (details.interfaceUp) R.string.title_on else R.string.title_off
                    State.BLOCKED -> R.string.title_blocked
                },
            ),
            null,
            animate,
        )
        swap(toggleText, getString(if (state == State.OFF) R.string.connect else R.string.disconnect), null, animate)

        val message = when (state) {
            State.OFF -> if (TunnelService.revoked) getString(R.string.vpn_revoked) else notice ?: TunnelService.error
            State.ON -> if (failed) getString(R.string.proxy_unverified) else null
            // Why the tunnel is down while the picked apps are cut off.
            State.BLOCKED -> TunnelService.error ?: getString(R.string.blocked_note)
            else -> null
        }
        // Until the saved data is open only a message can be shown.
        val n = pickedAppsCount()
        val text = when {
            message != null -> message
            !Store.isOpen -> return
            state != State.OFF -> RuPlural.pick(resources.getStringArray(R.array.sub_on), n).format(n)
            !Store.hasProfiles(this) -> getString(R.string.no_profiles)
            else -> RuPlural.pick(resources.getStringArray(R.array.sub_off), n).format(n)
        }
        swap(sub, text, getColor(if (message != null) R.color.ag_error else R.color.ag_text2), animate)
    }

    /** Sets [text] (and [color]); a change fades out and back in. */
    private fun swap(view: TextView, text: String, color: Int?, animate: Boolean) {
        val targetColor = color ?: view.currentTextColor
        val targetKey = "$text#$targetColor"
        val same = view.text.toString() == text && (color == null || view.currentTextColor == color)
        if (same && view.alpha == 1f) {
            view.tag = targetKey
            return
        }
        if (animate && view.tag == targetKey) return
        view.tag = targetKey
        view.animate().withEndAction(null).cancel()
        val apply = {
            view.text = text
            if (color != null) view.setTextColor(color)
        }
        if (!animate || same) {
            apply()
            view.alpha = 1f
            return
        }
        view.animate().alpha(0f).setDuration(100).withEndAction {
            if (view.tag != targetKey) return@withEndAction
            apply()
            view.animate().withEndAction(null).alpha(1f).setDuration(150).start()
        }.start()
    }

    private fun showStatusColor(color: Int, animate: Boolean) {
        colorAnim?.cancel()
        val paint: (Int) -> Unit = { c ->
            statusColor = c
            status.setTextColor(c)
            (dot.background.mutate() as? GradientDrawable)?.setColor(c)
        }
        if (!animate || statusColor == 0 || statusColor == color) return paint(color)
        colorAnim = ValueAnimator.ofArgb(statusColor, color).apply {
            duration = 250
            addUpdateListener { paint(it.animatedValue as Int) }
            start()
        }
    }

    private fun showPulse(on: Boolean) {
        if (on == (pulse != null)) return
        pulse?.cancel()
        pulse = null
        dot.alpha = 1f
        if (!on) return
        pulse = ObjectAnimator.ofFloat(dot, View.ALPHA, 1f, 0.3f).apply {
            duration = 700
            repeatMode = ValueAnimator.REVERSE
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
            start()
        }
    }

    private fun showGlow(on: Boolean, animate: Boolean) {
        glow.animate().cancel()
        if (!animate) {
            glow.alpha = 1f
            glow.visibility = if (on) View.VISIBLE else View.GONE
            return
        }
        if (on) {
            if (glow.visibility != View.VISIBLE) {
                glow.alpha = 0f
                glow.visibility = View.VISIBLE
            }
            glow.animate().alpha(1f).setDuration(300).start()
        } else if (glow.visibility == View.VISIBLE) {
            glow.animate().alpha(0f).setDuration(250).withEndAction { glow.visibility = View.GONE }.start()
        }
    }

    private fun connect(opId: String? = null) {
        if (!Store.isOpen) {
            afterLoad = { connect(opId) }
            return loadInBackground()
        }
        notice = when {
            Store.selected(this) == null -> getString(R.string.need_profile)
            pickedAppsCount() == 0 -> getString(R.string.need_apps)
            else -> null
        }
        if (notice != null) {
            val reason = if (Store.selected(this) == null) {
                TunnelLogRules.NEED_PROFILE
            } else {
                TunnelLogRules.NEED_APPS
            }
            // Not an operation end: no tunnel.connect.start exists for this tap.
            AppLog.i(
                LogComponent.TUNNEL,
                LogEvents.LOG_MESSAGE,
                "connect refused",
                mapOf("reason" to reason),
                opId = opId,
                result = "cancelled",
            )
            return showState(animate = true)
        }
        try {
            val consent = VpnService.prepare(this)
            // A consent dialog is needed only when the system says so.
            AppLog.i(
                LogComponent.TUNNEL,
                LogEvents.TUNNEL_PERMISSION_RESULT,
                "vpn prepare",
                mapOf("needs_consent" to (consent != null)),
                opId = opId,
            )
            if (consent != null) {
                pendingConnectOpId = opId
                startActivityForResult(consent, 1)
            } else {
                startTunnel(opId)
            }
        } catch (e: Exception) {
            // Some firmwares have no consent screen, or fail in prepare().
            AppLog.e(
                LogComponent.TUNNEL,
                LogEvents.TUNNEL_PERMISSION_RESULT,
                "vpn prepare failed",
                mapOf("granted" to false),
                throwable = e,
                opId = opId,
                result = "error",
            )
            notice = getString(R.string.no_vpn_permission)
            showState(animate = true)
        }
    }

    private fun startTunnel(opId: String? = null) {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            AppLog.i(
                LogComponent.DIAG,
                LogEvents.SYS_PERMISSION_REQUEST,
                "notification permission requested",
                mapOf("permission" to "POST_NOTIFICATIONS"),
                opId = opId,
            )
            // Requested only after VPN consent is settled so two system dialogs never race.
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
        TunnelService.connect(this, opId, TunnelLogRules.USER_CONNECT)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != 0) return
        val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
        AppLog.i(
            LogComponent.DIAG,
            LogEvents.SYS_PERMISSION_RESULT,
            "notification permission result",
            mapOf("permission" to "POST_NOTIFICATIONS", "granted" to granted),
        )
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != 1) return
        val granted = resultCode == RESULT_OK
        val opId = pendingConnectOpId
        pendingConnectOpId = null
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_PERMISSION_RESULT,
            "vpn permission result",
            mapOf("granted" to granted),
            opId = opId,
            result = if (granted) "ok" else "cancelled",
        )
        if (granted) {
            startTunnel(opId)
        } else {
            notice = getString(R.string.no_vpn_permission)
            showState(animate = true)
        }
    }
}
