package io.ashgate.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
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
 * and HTTP take the form. The Go core checks all of it.
 */
class ProfileActivity : Activity() {
    companion object {
        private const val REQ_QR_SCAN = 101
    }

    private lateinit var kind: RadioGroup
    private lateinit var link: EditText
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

    @Volatile
    private var closed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Форма содержит ссылку/пароль: скрываем из Recents и скриншотов.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.profile)
        kind = findViewById(R.id.kind)
        link = findViewById(R.id.link)
        proxy = findViewById(R.id.proxy)
        error = findViewById(R.id.error)
        save = findViewById(R.id.save)
        scanQr = findViewById(R.id.scan_qr)
        showQr = findViewById(R.id.show_qr)
        delete = findViewById(R.id.delete)

        id = intent.getStringExtra("id")
        kind.setOnCheckedChangeListener { _, checked ->
            val newKind = kindOf(checked)
            val oldKind = currentKind
            currentKind = newKind
            if (userReady && oldKind != null && oldKind != newKind) {
                AppLog.i(LogCategory.UI, "profile kind changed", mapOf("old" to oldKind, "new" to newKind))
            }
            link.visibility = if (checked == R.id.kind_vless) View.VISIBLE else View.GONE
            proxy.visibility = if (checked == R.id.kind_vless) View.GONE else View.VISIBLE
            findViewById<View>(R.id.proxy_note).visibility = proxy.visibility
        }
        save.onClick {
            AppLog.i(
                LogCategory.UI,
                "button clicked",
                mapOf("control" to "save", "screen" to "profile", "mode" to if (id == null) "create" else "edit"),
            )
            save()
        }

        if (Store.isOpen) {
            bindProfile(Store.find(this, id))
        } else {
            // При холодном восстановлении после process death открываем Keystore в фоне.
            save.isEnabled = false
            thread {
                val usable = Store.usable(this)
                val old = if (usable) Store.find(this, id) else null
                runOnUiThread {
                    if (closed || isFinishing || isDestroyed) return@runOnUiThread
                    if (!usable) return@runOnUiThread finish()
                    save.isEnabled = true
                    bindProfile(old)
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

    private fun bindProfile(old: JSONObject?) {
        kind.check(
            when (old?.optString("kind")) {
                "socks5" -> R.id.kind_socks5
                "http" -> R.id.kind_http
                else -> R.id.kind_vless
            },
        )
        currentKind = kindOf(kind.checkedRadioButtonId)
        if (old != null) {
            link.setText(old.optString("link"))
            if (old.optString("kind") != "vless") {
                field(R.id.name).setText(old.optString("name"))
                field(R.id.host).setText(old.optString("host"))
                field(R.id.port).setText(old.optInt("port").toString())
                field(R.id.user).setText(old.optString("user"))
                field(R.id.pass).setText(old.optString("pass"))
            }
            showQr.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.i(
                        LogCategory.UI,
                        "button clicked",
                        mapOf("control" to "show_qr", "screen" to "profile", "profileId" to id),
                    )
                    startActivity(
                        Intent(this@ProfileActivity, ProfileQrActivity::class.java)
                            .putExtra(ProfileQrActivity.EXTRA_PROFILE_ID, id),
                    )
                }
            }
            delete.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.i(
                        LogCategory.UI,
                        "button clicked",
                        mapOf("control" to "delete", "screen" to "profile", "profileId" to id),
                    )
                    confirmDelete()
                }
            }
        } else {
            scanQr.apply {
                visibility = View.VISIBLE
                onClick {
                    AppLog.i(LogCategory.UI, "button clicked", mapOf("control" to "scan_qr", "screen" to "profile"))
                    startActivityForResult(Intent(this@ProfileActivity, QrScanActivity::class.java), REQ_QR_SCAN)
                }
            }
        }
    }

    private fun confirmDelete() {
        val targetId = id ?: return
        AppLog.i(LogCategory.UI, "dialog opened", mapOf("dialog" to "delete_profile"))
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_confirm_title)
            .setMessage(R.string.delete_confirm_message)
            .setNegativeButton(R.string.cancel) { _, _ ->
                AppLog.i(LogCategory.UI, "dialog cancelled", mapOf("dialog" to "delete_profile"))
            }
            .setPositiveButton(R.string.delete) { _, _ ->
                closed = true
                save.isEnabled = false
                delete.isEnabled = false
                thread {
                    val wasSelected = Store.selectedId(this) == targetId
                    AppLog.i(
                        LogCategory.UI,
                        "dialog confirmed",
                        mapOf("dialog" to "delete_profile", "profileId" to targetId, "wasSelected" to wasSelected),
                    )
                    Store.delete(this, targetId)
                    runOnUiThread {
                        if (wasSelected) reconnect()
                        if (!isFinishing && !isDestroyed) finish()
                    }
                }
            }
            .setOnCancelListener {
                AppLog.d(
                    LogCategory.UI,
                    "dialog cancelled",
                    mapOf("dialog" to "delete_profile", "source" to "touch_outside_or_back"),
                )
            }
            .setOnDismissListener {
                AppLog.d(LogCategory.UI, "dialog dismissed", mapOf("dialog" to "delete_profile"))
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

    private fun save() {
        error.visibility = View.GONE
        save.isEnabled = false
        scanQr.isEnabled = false
        showQr.isEnabled = false
        delete.isEnabled = false
        val vless = kind.checkedRadioButtonId == R.id.kind_vless
        val pasted = link.text.toString().trim()
        val proxyKind = if (kind.checkedRadioButtonId == R.id.kind_http) "http" else "socks5"
        val form = listOf(R.id.name, R.id.host, R.id.port, R.id.user, R.id.pass).map(::text)
        val mode = if (id == null) "create" else "edit"
        val importKind = if (vless) "vless" else proxyKind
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
                )
            } catch (e: Exception) {
                thrown = e
                failure = e.message ?: e.javaClass.simpleName
            }
            if (thrown != null) {
                // The pasted link and the password never reach the log; AppLog redacts what it gets.
                AppLog.w(
                    LogCategory.ERROR,
                    "profile save failed",
                    mapOf("mode" to mode, "kind" to importKind),
                    throwable = thrown,
                )
            } else {
                AppLog.i(LogCategory.UI, "profile saved", mapOf("mode" to mode, "kind" to importKind))
            }
            runOnUiThread {
                if (closed || isFinishing || isDestroyed) return@runOnUiThread
                val message = failure
                if (message == null) {
                    finish()
                } else {
                    save.isEnabled = true
                    scanQr.isEnabled = true
                    showQr.isEnabled = true
                    delete.isEnabled = true
                    error.text = message
                    error.visibility = View.VISIBLE
                }
            }
        }
    }

    /** A running tunnel picks up the changed profile, or stops when none are left. */
    private fun reconnect() {
        if (TunnelService.state == State.OFF) return
        if (Store.selectedId(this) == null) TunnelService.disconnect(this) else TunnelService.connect(this)
    }
}
