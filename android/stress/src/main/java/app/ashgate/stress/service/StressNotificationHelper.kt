package app.ashgate.stress.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.PowerManager
import app.ashgate.stress.R
import app.ashgate.stress.security.ReportSanitizer
import app.ashgate.stress.ui.MainActivity

/**
 * Manages the foreground service notification and partial [PowerManager.WakeLock]
 * for [StressService].
 */
internal class StressNotificationHelper(
    private val service: Service,
    private val stopAction: String,
    private val logError: (String) -> Unit
) {
    private var wakeLock: PowerManager.WakeLock? = null
    private val wakeLockGuard = Any()

    fun acquireWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val pm = service.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
                val wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AshgateStress::RunWakeLock").apply {
                    setReferenceCounted(false)
                }
                wl.acquire(WAKE_LOCK_TIMEOUT_MS)
                wakeLock = wl
            } catch (_: Exception) {
            }
        }
    }

    fun releaseWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val wl = wakeLock
                if (wl != null && wl.isHeld) {
                    wl.release()
                }
            } catch (_: Exception) {
            } finally {
                wakeLock = null
            }
        }
    }

    fun ensureForeground(contentText: String) {
        val notification = buildNotification(contentText)
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                service.startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                service.startForeground(NOTIF_ID, notification)
            }
        } catch (e: Exception) {
            logError("startForeground ошибка: ${e.message ?: e::class.java.simpleName}")
        }
    }

    fun updateNotification(contentText: String) {
        try {
            val nm = service.getSystemService(NotificationManager::class.java) ?: return
            nm.notify(NOTIF_ID, buildNotification(contentText))
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    fun stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
            } else {
                service.stopForeground(true)
            }
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    private fun buildNotification(contentText: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            val nm = service.getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    service.getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                )
            )
            Notification.Builder(service, CHANNEL_ID)
        } else {
            Notification.Builder(service)
        }

        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val openIntent = PendingIntent.getActivity(
            service,
            0,
            Intent(service, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            ),
            flags
        )
        val stopIntent = PendingIntent.getService(
            service,
            1,
            Intent(service, StressService::class.java).setAction(stopAction),
            flags
        )

        return builder
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(service.getString(R.string.app_name))
            .setContentText(ReportSanitizer.sanitizeText(contentText))
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, service.getString(R.string.btn_stop), stopIntent).build()
            )
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "ashgate_stress_run"
        private const val NOTIF_ID = 4101
        private const val WAKE_LOCK_TIMEOUT_MS = 15 * 60 * 1000L
    }
}
