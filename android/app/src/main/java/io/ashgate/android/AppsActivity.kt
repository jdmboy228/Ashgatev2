package io.ashgate.android

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.ResolveInfo
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.LruCache
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import io.ashgate.android.TunnelService.State
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/** The apps that go through the tunnel: every app with a launcher icon, with a check. */
class AppsActivity : Activity() {
    /** null до загрузки списка, чтобы ранний onPause() не принял начальные приложения за изменение. */
    private var before: Set<String>? = null

    /** Last app set confirmed committed to Store; drives tunnel updates in onPause. */
    private var committedApps: Set<String>? = null

    /** Pending async saveApps calls that have not yet finished on the store queue. */
    private var inFlightSaves = 0
    private var saveSeq = 0L
    private var paused = false

    /** The text in the search box; kept until the list is loaded. */
    private var query = ""

    /** null до загрузки списка: поиск, набранный раньше, применится при его создании. */
    private var adapter: Adapter? = null

    private class App(val pkg: String, val label: String, val info: ResolveInfo)

    /** Icons are read for the rows on screen, one at a time; a few screens of them are kept. */
    private val iconLoader = Executors.newSingleThreadExecutor()
    private val icons = LruCache<String, Drawable>(64)

    companion object {
        private val labels = java.util.concurrent.ConcurrentHashMap<String, String>()

        @Volatile
        var cachedPackages: Set<String>? = null
            private set

        /** Apps with a launcher icon, without Ashgate itself. Slow: call off the main thread. */
        fun launcherApps(ctx: Context) =
            ctx.packageManager.queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0,
            ).filter { it.activityInfo.packageName != ctx.packageName }.distinctBy { it.activityInfo.packageName }
                .also { list -> cachedPackages = list.mapTo(HashSet()) { it.activityInfo.packageName } }

        fun installedPackages(ctx: Context): Set<String> =
            cachedPackages ?: launcherApps(ctx).mapTo(HashSet()) { it.activityInfo.packageName }

        fun invalidateCache() {
            cachedPackages = null
        }

        fun labelOf(pm: android.content.pm.PackageManager, info: ResolveInfo): String {
            val pkg = info.activityInfo.packageName
            return labels.getOrPut(pkg) { info.activityInfo.applicationInfo.loadLabel(pm).toString() }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.apps)
        findViewById<View>(R.id.back).onClick {
            AppLog.d(LogComponent.UI, LogEvents.UI_BUTTON_CLICK, "button clicked", mapOf("button" to "back"))
            finish()
        }
        findViewById<TextView>(R.id.title).apply { setText(R.string.apps); typeface = Fonts.extrabold(context) }
        findViewById<TextView>(R.id.sub).apply { setText(R.string.apps_sub); typeface = Fonts.medium(context) }
        Fonts.set(Fonts.medium(this), findViewById(R.id.note))
        val list = findViewById<ListView>(R.id.list)
        val empty = findViewById<TextView>(R.id.search_empty)
        // Поиск не берёт фокус при открытии экрана: его держит корневой layout
        // (focusableInTouchMode в apps.xml), поэтому клавиатура не открывается сама.
        findViewById<EditText>(R.id.search).addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                query = s?.toString().orEmpty()
                val current = adapter ?: return
                current.setQuery(query)
                empty.visibility = if (query.isNotBlank() && current.getCount() == 0) View.VISIBLE else View.GONE
            }
        })
        // Открытие Store (если холодный старт) и чтение списка приложений выполняем в фоне.
        thread {
            if (!Store.usable(this)) {
                runOnUiThread { if (!isFinishing && !isDestroyed) finish() }
                return@thread
            }
            val initial = Store.apps(this)
            val selection = AppSelection(initial)
            val chosen = selection.chosen
            val found = try {
                launcherApps(this)
            } catch (e: Exception) {
                AppLog.e(
                    LogComponent.UI,
                    LogEvents.UI_ERROR_UNHANDLED,
                    "launcher apps query failed",
                    throwable = e,
                    rateLimitKey = "launcher_apps",
                )
                emptyList<ResolveInfo>()
            }
            val apps = found
                .map {
                    val pkg = it.activityInfo.packageName
                    val label = selection.addInstalled(pkg, { labelOf(packageManager, it) }) { e ->
                        AppLog.d(
                            LogComponent.UI,
                            LogEvents.UI_ERROR_UNHANDLED,
                            "app label read failed",
                            mapOf("process" to pkg),
                            throwable = e,
                            rateLimitKey = "app_label",
                        )
                    }
                    App(pkg, label, it)
                }
                // Сначала выбранные, затем по имени без зависимости от локали.
                .sortedWith(compareBy({ it.pkg !in chosen }, { it.label.lowercase(Locale.ROOT) }))
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                before = initial
                committedApps = initial
                val displayed = initial.toMutableSet()
                val rows = Adapter(apps, displayed)
                rows.setQuery(query)
                adapter = rows
                list.adapter = rows
                empty.visibility = if (query.isNotBlank() && rows.getCount() == 0) View.VISIBLE else View.GONE
                list.alpha = 0f
                list.animate().alpha(1f).setDuration(200).start()
                list.setOnItemClickListener { _, row, position, _ ->
                    val app = rows.getItem(position) as? App ?: return@setOnItemClickListener
                    selection.toggle(app.pkg)
                    val target = chosen.toSet()
                    val isOn = app.pkg in target
                    val uid = try {
                        app.info.activityInfo.applicationInfo.uid
                    } catch (_: Exception) {
                        -1
                    }
                    val opId = AppLog.newId()
                    val appCtx = applicationContext
                    val seq = ++saveSeq
                    inFlightSaves++
                    val handleFailure: (Throwable?) -> Unit = { err ->
                        runOnUiThread {
                            inFlightSaves = (inFlightSaves - 1).coerceAtLeast(0)
                            val committed = committedApps ?: initial
                            if (seq == saveSeq) {
                                chosen.clear()
                                chosen.addAll(committed)
                            }
                            val msg = if (err is Store.Unavailable) {
                                R.string.store_unavailable
                            } else {
                                R.string.store_save_failed
                            }
                            Toast.makeText(appCtx, msg, Toast.LENGTH_SHORT).show()
                            if (!isFinishing && !isDestroyed) {
                                rows.notifyDataSetChanged()
                            }
                            if (paused && inFlightSaves == 0) applyRoutingChanges(appCtx)
                        }
                    }
                    try {
                        Store.saveApps(appCtx, target) { ok, err ->
                            if (!ok) {
                                handleFailure(err)
                                return@saveApps
                            }
                            runOnUiThread {
                                inFlightSaves = (inFlightSaves - 1).coerceAtLeast(0)
                                committedApps = target
                                displayed.clear()
                                displayed.addAll(target)
                                AppLog.i(
                                    LogComponent.UI,
                                    LogEvents.UI_RULE_CHANGE,
                                    "app rule toggled",
                                    mapOf(
                                        "action" to if (isOn) "enable" else "disable",
                                        "process" to app.pkg,
                                        "uid" to uid,
                                        "enabled" to isOn,
                                        "selected_count" to target.size,
                                    ),
                                    opId = opId,
                                )
                                if (!isFinishing && !isDestroyed) {
                                    rows.notifyDataSetChanged()
                                    if (row.findViewById<View>(R.id.icon)?.tag == app.pkg) {
                                        pop(row.findViewById(R.id.check))
                                    }
                                }
                                if (paused && inFlightSaves == 0) applyRoutingChanges(appCtx)
                            }
                        }
                    } catch (e: Exception) {
                        AppLog.e(
                            LogComponent.CONFIG,
                            LogEvents.CONFIG_SAVE_END,
                            "apps save failed",
                            mapOf("apps_count" to target.size),
                            throwable = e,
                            result = "error",
                        )
                        handleFailure(e)
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        iconLoader.shutdownNow()
        super.onDestroy()
    }

    private fun showIcon(view: ImageView, app: App) {
        view.tag = app.pkg
        val known = icons.get(app.pkg)
        view.setImageDrawable(known)
        if (known != null || iconLoader.isShutdown) return
        iconLoader.execute {
            // The row may have scrolled away and now show another app.
            if (view.tag != app.pkg) return@execute
            val icon = try {
                app.info.activityInfo.applicationInfo.loadIcon(packageManager)
            } catch (e: Exception) {
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_ERROR_UNHANDLED,
                    "app icon load failed",
                    mapOf("process" to app.pkg),
                    throwable = e,
                    rateLimitKey = "app_icon",
                )
                return@execute
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                icons.put(app.pkg, icon)
                if (view.tag == app.pkg) view.setImageDrawable(icon)
            }
        }
    }

    /** The check circle grows back from a little smaller when it flips. */
    private fun pop(check: View) {
        check.animate().cancel()
        check.scaleX = 0.75f
        check.scaleY = 0.75f
        check.animate().scaleX(1f).scaleY(1f).setDuration(200)
            .setInterpolator(android.view.animation.OvershootInterpolator(2f)).start()
    }

    override fun onResume() {
        super.onResume()
        paused = false
    }

    override fun onPause() {
        paused = true
        super.onPause()
        if (inFlightSaves == 0) applyRoutingChanges(applicationContext)
    }

    private fun applyRoutingChanges(ctx: Context) {
        val initial = before ?: return
        val now = committedApps ?: return
        if (now == initial) return
        val tunnelOff = TunnelService.state == State.OFF
        val action = when {
            tunnelOff -> "none"
            now.isEmpty() -> "disconnect"
            else -> "reconnect"
        }
        val opId = AppLog.newId()
        AppLog.i(
            LogComponent.ROUTING,
            LogEvents.ROUTING_CONFIG_APPLY,
            "routing rules changed",
            mapOf(
                "added" to (now - initial).size,
                "removed" to (initial - now).size,
                "rules" to now.size,
                "tunnel_action" to action,
            ),
            opId = opId,
        )
        before = now
        // Пересобираем запущенный туннель с новым списком приложений.
        if (!tunnelOff) {
            if (now.isEmpty()) {
                TunnelService.disconnect(ctx, opId, TunnelLogRules.RULES_CHANGED)
            } else {
                TunnelService.connect(ctx, opId, TunnelLogRules.RULES_CHANGED)
            }
        }
    }

    /**
     * Picked apps, then the caption «ОСТАЛЬНЫЕ · N», then the rest. The order
     * and the caption are fixed when the screen opens, as the order was before.
     * While a search query is set, only matching apps are shown, without the caption.
     */
    private inner class Adapter(
        private val apps: List<App>,
        private val chosen: Set<String>,
    ) : BaseAdapter() {
        private val picked = apps.count { it.pkg in chosen }

        /** Where the caption goes in the full list, or -1 when nothing was picked or everything was. */
        private val fullCaption = if (picked == 0 || picked == apps.size) -1 else picked

        /** The rows on screen: the whole list, or its matches. */
        private var shown: List<App> = apps

        /** Where the caption goes among [shown], or -1 for a search. */
        private var caption = fullCaption

        /** Shows only the apps matching [query]; a blank query shows all with the caption. */
        fun setQuery(query: String) {
            shown = AppSearchFilter.filter(apps, query, { it.label }, { it.pkg })
            caption = if (query.isBlank()) fullCaption else -1
            notifyDataSetChanged()
        }

        override fun getCount() = shown.size + if (caption >= 0) 1 else 0

        override fun getItem(position: Int): Any? = when {
            position == caption -> null
            caption in 0 until position -> shown[position - 1]
            else -> shown[position]
        }

        override fun getItemId(position: Int) = position.toLong()

        override fun getViewTypeCount() = 2

        override fun getItemViewType(position: Int) = if (position == caption) 1 else 0

        override fun areAllItemsEnabled() = caption < 0

        override fun isEnabled(position: Int) = position != caption

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            if (position == caption) {
                val v = (convertView ?: layoutInflater.inflate(R.layout.group_caption, parent, false)) as TextView
                v.typeface = Fonts.monoSemibold(this@AppsActivity)
                v.text = getString(R.string.apps_rest, shown.size - picked)
                return v
            }
            val v = convertView ?: layoutInflater.inflate(R.layout.app_row, parent, false)
            val app = getItem(position) as App
            val on = app.pkg in chosen
            showIcon(v.findViewById(R.id.icon), app)
            v.findViewById<TextView>(R.id.name).apply {
                text = app.label
                typeface = if (on) Fonts.semibold(this@AppsActivity) else Fonts.medium(this@AppsActivity)
                setTextColor(getColor(if (on) R.color.ag_text1 else R.color.ag_text2_strong))
            }
            v.findViewById<ImageView>(R.id.check)
                .setImageResource(if (on) R.drawable.ic_check_circle_on else R.drawable.ic_check_circle_off)
            return v
        }
    }
}
