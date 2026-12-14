package io.ashgate.android

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.RadioGroup
import android.widget.TextView
import io.ashgate.android.TunnelService.State
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Adds or edits a profile. VLESS takes a vless:// link or a 3x-ui
 * subscription address (every XHTTP server of it becomes a profile); SOCKS5
 * and HTTP take the form or a pasted link. The Go core checks all of it.
 */
class ProfileActivity : Activity() {
    companion object {
        private const val REQ_QR_SCAN = 101
    }

    private lateinit var kind: RadioGroup
    private lateinit var link: EditText
    private lateinit var proxyLink: EditText
    private val activeLink get() = if (kind.checkedRadioButtonId == R.id.kind_vless) link else proxyLink
    private lateinit var proxy: View
    private lateinit var error: TextView
    private lateinit var save: Button
    private lateinit var scanQr: Button
    private lateinit var showQr: Button
    private lateinit var delete: Button
    private var id: String? = null

    /** The kind shown now: a programmatic setup or a restore is not logged as a user change. */
    private var currentKind: String? = null

    /** False until the first onResume: the RadioGroup restores its state before that. */
    private var userReady = false
    private var updating = false
    private var confirmPlainHttp = false
    private var invalidPaste = false

    @Volatile
    private var closed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Форма содержит ссылку/пароль: скрываем из Recents и скриншотов.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.profile)
        kind = findViewById(R.id.kind)
        link = findViewById(R.id.link)
        proxyLink = findViewById(R.id.proxy_link)
        proxy = findViewById(R.id.proxy)
        error = findViewById(R.id.error)
        save = findViewById(R.id.save)
        scanQr = findViewById(R.id.scan_qr)
        showQr = findViewById(R.id.show_qr)
        delete = findViewById(R.id.delete)

        id = intent.getStringExtra("id")
        confirmPlainHttp = savedInstanceState?.getBoolean("confirmPlainHttp") == true
        invalidPaste = savedInstanceState?.getBoolean("invalidPaste") == true
        kind.setOnCheckedChangeListener { _, checked ->
            val newKind = kindOf(checked)
            val oldKind = currentKind
            currentKind = newKind
            if (userReady && !updating && oldKind != null && oldKind != newKind) {
                proxyLink.text.clear()
                clearPasteError()
                AppLog.i(
                    LogComponent.UI,
                    LogEvents.UI_TOGGLE_CHANGE,
                    "profile kind changed",
                    mapOf("setting" to "profile_kind", "old" to oldKind, "new" to newKind),
                )
            }
            link.visibility = if (checked == R.id.kind_vless) View.VISIBLE else View.GONE
            proxy.visibility = if (checked == R.id.kind_vless) View.GONE else View.VISIBLE
            proxyLink.visibility = proxy.visibility
            findViewById<View>(R.id.proxy_note).visibility = proxy.visibility
        }
        findViewById<Button>(R.id.paste_link).onClick {
            val clip = try {
                getSystemService(ClipboardManager::class.java)?.primaryClip
            } catch (_: SecurityException) {
                null
            }
            val value = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()?.trim()
            if (value.isNullOrEmpty()) {
                error.setText(R.string.clipboard_empty)
                error.visibility = View.VISIBLE
            } else {
                applyInput(value)
            }
        }
        save.onClick {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_BUTTON_CLICK,
                "button clicked",
                mapOf("button" to "save", "mode" to if (id == null) "create" else "edit"),
            )
            save()
        }

        if (Store.isOpen) {
            bindProfile(Store.find(this, id), savedInstanceState != null)
        } else {
            // При холодном восстановлении после process death открываем Keystore в фоне.
            setButtonsEnabled(false)
            thread {
                val usable = Store.usable(this)
                val old = if (usable) Store.find(this, id) else null
                runOnUiThread {
                    if (closed || isFinishing || isDestroyed) return@runOnUiThread
                    if (!usable) return@runOnUiThread finish()
                    setButtonsEnabled(true)
                    bindProfile(old, savedInstanceState != null)
                }
            }
        }
    }

    private fun kindOf(checkedId: Int): String = when (checkedId) {
        R.id.kind_http -> "http"
        R.id.kind_socks5 -> "socks5"
        else -> "vless"
    }

    override fun onResume() {
        super.onResume()
        userReady = true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("confirmPlainHttp", confirmPlainHttp)
        outState.putBoolean("invalidPaste", invalidPaste)
        super.onSaveInstanceState(outState)
    }

    private fun bindProfile(old: JSONObject?, restoring: Boolean) {
        if (!restoring) {
            kind.check(
                when (old?.optString("kind")) {
                    "socks5" -> R.id.kind_socks5
                    "http" -> R.id.kind_http
                    else -> R.id.kind_vless
                },
            )
            if (old != null && old.optString("kind") == "vless") link.setText(old.optString("link"))
        }
        currentKind = kindOf(kind.checkedRadioButtonId)
        if (old != null) {
            if (!restoring && old.optString("kind") != "vless") {
                field(R.id.name).setText(old.optString("name"))
                field(R.id.host).setText(old.optString("host"))
                field(R.id.port).setText(old.optInt("port").toString())
                field(R.id.user).setText(old.optString("user"))
                field(R.id.pass).setText(old.optString("pass"))
            }
            showQr.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.d(
                        LogComponent.UI,
                        LogEvents.UI_BUTTON_CLICK,
                        "button clicked",
                        mapOf("button" to "show_qr", "profile_id" to (this@ProfileActivity.id?.take(8) ?: "")),
                    )
                    startActivity(
                        Intent(this@ProfileActivity, ProfileQrActivity::class.java)
                            .putExtra(ProfileQrActivity.EXTRA_PROFILE_ID, this@ProfileActivity.id),
                    )
                }
            }
            delete.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.d(
                        LogComponent.UI,
                        LogEvents.UI_BUTTON_CLICK,
                        "button clicked",
                        mapOf("button" to "delete", "profile_id" to (this@ProfileActivity.id?.take(8) ?: "")),
                    )
                    confirmDelete()
                }
            }
        } else {
            scanQr.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.d(
                        LogComponent.UI,
                        LogEvents.UI_BUTTON_CLICK,
                        "button clicked",
                        mapOf("button" to "scan_qr"),
                    )
                    startActivityForResult(Intent(this@ProfileActivity, QrScanActivity::class.java), REQ_QR_SCAN)
                }
            }
        }
        if (invalidPaste) showInvalidPaste()
        val watcher = object : TextWatcher {
            private var pasted: String? = null
            private var previous: String? = null

            override fun beforeTextChanged(s: CharSequence, start: Int, count: Int, after: Int) {
                if (!userReady || updating) return
                previous = if (after > 1 && s === activeLink.text) s.toString() else null
            }

            override fun onTextChanged(s: CharSequence, start: Int, before: Int, count: Int) {
                if (!userReady || updating) return
                clearPasteError()
                // A paste into an existing link can leave the old text on either side.
                pasted = if (previous != null) {
                    s.subSequence(start, start + count).toString().trim()
                } else null
            }

            override fun afterTextChanged(s: Editable) {
                val value = pasted ?: return
                pasted = null
                applyInput(value, previous)
                previous = null
            }
        }
        for (fieldId in listOf(R.id.link, R.id.proxy_link, R.id.name, R.id.host, R.id.port, R.id.user, R.id.pass)) {
            field(fieldId).addTextChangedListener(watcher)
        }
    }

    private fun clearPasteError() {
        invalidPaste = false
        error.visibility = View.GONE
    }

    private fun showInvalidPaste() {
        invalidPaste = true
        error.setText(R.string.invalid_proxy_link)
        error.visibility = View.VISIBLE
    }

    private fun applyInput(value: String, previous: String? = null) {
        updating = true
        try {
            clearPasteError()
            when (val input = ProfileInput.formInput(value)) {
                ProfileInput.Kind.INVALID_PROXY -> {
                    if (previous != null) activeLink.setText(previous)
                    showInvalidPaste()
                }
                is ProfileInput.Proxy -> {
                    if (activeLink === link && previous != null) link.setText(previous)
                    proxyLink.text.clear()
                    confirmPlainHttp = input.confirmPlainHttp
                    kind.check(if (input.kind == "http") R.id.kind_http else R.id.kind_socks5)
                    field(R.id.name).setText(input.name)
                    field(R.id.host).setText(input.host)
                    field(R.id.port).setText(input.port.toString())
                    field(R.id.user).setText(input.user)
                    field(R.id.pass).setText(input.pass)
                }
                else -> {
                    proxyLink.text.clear()
                    kind.check(R.id.kind_vless)
                    if (link.text.toString() != value) link.setText(value)
                }
            }
        } finally {
            updating = false
        }
    }

    private fun confirmDelete() {
        val targetId = id ?: return
        AppLog.i(LogComponent.UI, LogEvents.UI_DIALOG_OPEN, "dialog opened", mapOf("dialog" to "delete_profile"))
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_confirm_title)
            .setMessage(R.string.delete_confirm_message)
            .setNegativeButton(R.string.cancel) { _, _ ->
                AppLog.i(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog cancelled",
                    mapOf("dialog" to "delete_profile"),
                    result = "cancelled",
                )
            }
            .setPositiveButton(R.string.delete) { _, _ ->
                AppLog.i(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog confirmed",
                    mapOf("dialog" to "delete_profile", "profile_id" to targetId.take(8)),
                    result = "confirmed",
                )
                error.visibility = View.GONE
                setButtonsEnabled(false)
                thread {
                    val delOp = AppLog.startOp(
                        LogComponent.UI,
                        "ui.profile.delete",
                        "delete profile",
                        fields = mapOf("profile_id" to targetId.take(8)),
                    )
                    var thrown: Exception? = null
                    // A queued selection may commit before this deletion.
                    val selectionChanged = try {
                        Store.delete(this, targetId)
                    } catch (e: Exception) {
                        thrown = e
                        false
                    }
                    delOp.end(throwable = thrown)
                    runOnUiThread {
                        val err = thrown
                        if (err == null) {
                            if (selectionChanged) reconnect(delOp.id)
                            if (!closed && !isFinishing && !isDestroyed) {
                                closed = true
                                finish()
                            }
                        } else if (!closed && !isFinishing && !isDestroyed) {
                            setButtonsEnabled(true)
                            error.text = errorMessage(err)
                            error.visibility = View.VISIBLE
                        }
                    }
                }
            }
            .setOnCancelListener {
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog cancelled",
                    mapOf("dialog" to "delete_profile", "trigger" to "touch_outside_or_back"),
                    result = "cancelled",
                )
            }
            .setOnDismissListener {
                AppLog.d(
                    LogComponent.UI,
                    LogEvents.UI_DIALOG_CLOSE,
                    "dialog dismissed",
                    mapOf("dialog" to "delete_profile"),
                )
            }
            .show()
    }

    override fun onDestroy() {
        closed = true
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_QR_SCAN && resultCode == RESULT_OK) {
            finish()
        }
    }

    private fun field(id: Int): EditText = findViewById(id)

    private fun text(id: Int): String = field(id).text.toString()

    private fun setButtonsEnabled(enabled: Boolean) {
        findViewById<Button>(R.id.paste_link).isEnabled = enabled
        save.isEnabled = enabled
        scanQr.isEnabled = enabled
        showQr.isEnabled = enabled
        delete.isEnabled = enabled
    }

    private fun errorMessage(e: Exception): String = when (e) {
        is Store.Unavailable -> getString(R.string.store_unavailable)
        else -> e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.store_save_failed)
    }

    private fun save() {
        if (invalidPaste) return showInvalidPaste()
        val value = activeLink.text.toString().trim()
        // A manually typed proxy has no earlier draft to restore on import.
        if (value.isNotEmpty()) applyInput(value, previous = "")
        if (invalidPaste) return
        if (confirmPlainHttp && kind.checkedRadioButtonId == R.id.kind_http) {
            AlertDialog.Builder(this)
                .setMessage(R.string.proxy_http_warning)
                .setNegativeButton(R.string.cancel, null)
                .setPositiveButton(R.string.save_plain_http) { _, _ -> persistForm() }
                .show()
            return
        }
        persistForm()
    }

    private fun persistForm() {
        error.visibility = View.GONE
        setButtonsEnabled(false)
        val vless = kind.checkedRadioButtonId == R.id.kind_vless
        val pasted = if (vless) link.text.toString().trim() else ""
        val proxyKind = if (kind.checkedRadioButtonId == R.id.kind_http) "http" else "socks5"
        val form = listOf(R.id.name, R.id.host, R.id.port, R.id.user, R.id.pass).map(::text)
        val mode = if (id == null) "create" else "edit"
        val importKind = if (vless) "vless" else proxyKind
        // Starts before the worker, so every fetch and save of this import nests under one op.
        val op = AppLog.startOp(
            LogComponent.UI,
            "ui.profile.import",
            "save profile",
            fields = mapOf("mode" to mode, "kind" to importKind),
        )
        thread {
            var failure: String? = null
            var thrown: Exception? = null
            try {
                ProfileImporter.importForm(
                    this,
                    vless,
                    pasted,
                    proxyKind,
                    form[0],
                    form[1],
                    form[2].trim().toLongOrNull() ?: 0,
                    form[3],
                    form[4],
                    id,
                    parentOp = op,
                )
            } catch (e: Exception) {
                thrown = e
                failure = errorMessage(e)
            }
            // The pasted link and the password never reach the log; the op records only the outcome.
            op.end(throwable = thrown)
            runOnUiThread {
                if (closed || isFinishing || isDestroyed) return@runOnUiThread
                val message = failure
                if (message == null) {
                    finish()
                } else {
                    setButtonsEnabled(true)
                    error.text = message
                    error.visibility = View.VISIBLE
                }
            }
        }
    }

    /** A running tunnel picks up the changed profile, or stops when none are left. */
    private fun reconnect(opId: String? = null) {
        if (TunnelService.state == State.OFF) return
        val appCtx = applicationContext
        if (Store.selectedId(appCtx) == null) {
            TunnelService.disconnect(appCtx, opId, TunnelLogRules.PROFILE_SWITCH)
        } else {
            TunnelService.connect(appCtx, opId, TunnelLogRules.PROFILE_SWITCH)
        }
    }
}
