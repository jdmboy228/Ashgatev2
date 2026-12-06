package app.ashgate.stress.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.NetworkKind
import java.net.Inet6Address
import java.util.concurrent.CopyOnWriteArrayList

data class NetworkState(
    val networkKind: NetworkKind = NetworkKind.OTHER,
    val hasNetwork: Boolean = false,
    val vpnActive: Boolean = false,
    val physicalHasGlobalIpv6: Boolean = false,
    val privateDnsActive: Boolean = false,
    val linkDnsIps: List<String> = emptyList()
)

data class TransitionEvent(
    val timestampMs: Long,
    val label: String
)

/**
 * Tracks active physical (non-VPN) transport, physical global IPv6 presence, Private DNS,
 * VPN up/down state, link DNS servers, and screen ON/OFF transitions.
 */
class NetworkMonitor(context: Context) {

    private val appContext = context.applicationContext
    private val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val lock = Any()
    private val listeners = CopyOnWriteArrayList<(NetworkState) -> Unit>()
    private val transitionListeners = CopyOnWriteArrayList<(TransitionEvent) -> Unit>()
    private val events = ArrayList<TransitionEvent>(64)

    @Volatile
    private var started = false

    @Volatile
    private var currentState: NetworkState = queryCurrentState()

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refreshState()
        }

        override fun onLost(network: Network) {
            refreshState()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refreshState()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshState()
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> recordEvent("SCREEN_OFF")
                Intent.ACTION_SCREEN_ON -> recordEvent("SCREEN_ON")
            }
        }
    }

    fun start() {
        synchronized(lock) {
            if (started) return
            started = true
        }
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm?.registerNetworkCallback(request, networkCallback)
        } catch (_: Exception) {
        }
        try {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
            }
            if (Build.VERSION.SDK_INT >= 33) {
                appContext.registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                appContext.registerReceiver(screenReceiver, filter)
            }
        } catch (_: Exception) {
        }
        refreshState()
    }

    fun stop() {
        synchronized(lock) {
            if (!started) return
            started = false
        }
        try {
            cm?.unregisterNetworkCallback(networkCallback)
        } catch (_: Exception) {
        }
        try {
            appContext.unregisterReceiver(screenReceiver)
        } catch (_: Exception) {
        }
    }

    fun snapshot(): NetworkState = refreshState()

    fun latestCached(): NetworkState = currentState

    fun addListener(listener: (NetworkState) -> Unit) {
        listeners.addIfAbsent(listener)
    }

    fun removeListener(listener: (NetworkState) -> Unit) {
        listeners.remove(listener)
    }

    fun addTransitionListener(listener: (TransitionEvent) -> Unit) {
        transitionListeners.addIfAbsent(listener)
    }

    fun removeTransitionListener(listener: (TransitionEvent) -> Unit) {
        transitionListeners.remove(listener)
    }

    fun eventsSince(sinceMs: Long): List<TransitionEvent> = synchronized(events) {
        events.filter { it.timestampMs >= sinceMs }
    }

    fun latestEventSince(sinceMs: Long): TransitionEvent? = synchronized(events) {
        events.lastOrNull { it.timestampMs >= sinceMs }
    }

    fun refreshState(): NetworkState {
        val next = queryCurrentState()
        val prev: NetworkState
        val changed: Boolean
        synchronized(lock) {
            prev = currentState
            changed = prev != next
            currentState = next
        }
        if (changed) {
            detectTransitions(prev, next)
            for (listener in listeners) {
                listener(next)
            }
        }
        return next
    }

    private fun detectTransitions(prev: NetworkState, next: NetworkState) {
        if (!prev.vpnActive && next.vpnActive) {
            recordEvent("VPN_UP")
        } else if (prev.vpnActive && !next.vpnActive) {
            recordEvent("VPN_DOWN")
        }

        if (prev.hasNetwork && !next.hasNetwork) {
            recordEvent("NETWORK_LOST")
        } else if (!prev.hasNetwork && next.hasNetwork) {
            recordEvent("NETWORK_AVAILABLE (${next.networkKind.name})")
        } else if (prev.hasNetwork && next.hasNetwork && prev.networkKind != next.networkKind) {
            recordEvent("${prev.networkKind.name} -> ${next.networkKind.name}")
        }
    }

    private fun recordEvent(label: String) {
        val ev = TransitionEvent(timestampMs = System.currentTimeMillis(), label = label)
        synchronized(events) {
            if (events.size >= MAX_EVENTS) {
                events.removeAt(0)
            }
            events.add(ev)
        }
        for (listener in transitionListeners) {
            listener(ev)
        }
    }

    @Suppress("DEPRECATION")
    private fun queryCurrentState(): NetworkState {
        val manager = cm ?: return NetworkState()
        var vpnActive = false
        var bestPhysical: Network? = null
        var bestCaps: NetworkCapabilities? = null
        var bestRank = Int.MAX_VALUE
        var bestValidated = false

        val allNets = try {
            manager.allNetworks
        } catch (_: Exception) {
            emptyArray()
        }

        for (net in allNets) {
            val caps = try {
                manager.getNetworkCapabilities(net)
            } catch (_: Exception) {
                null
            } ?: continue

            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                vpnActive = true
                continue
            }
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue

            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val rank = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
                else -> 3
            }
            val better = bestPhysical == null ||
                (validated && !bestValidated) ||
                (validated == bestValidated && rank < bestRank)
            if (better) {
                bestPhysical = net
                bestCaps = caps
                bestRank = rank
                bestValidated = validated
            }
        }

        val activeNet = try {
            manager.activeNetwork
        } catch (_: Exception) {
            null
        }
        val activeCaps = activeNet?.let {
            try {
                manager.getNetworkCapabilities(it)
            } catch (_: Exception) {
                null
            }
        }
        if (activeCaps != null && activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            vpnActive = true
        }
        if (bestPhysical == null && activeNet != null && activeCaps != null &&
            !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
            bestPhysical = activeNet
            bestCaps = activeCaps
        }

        val kind = when {
            bestCaps == null -> NetworkKind.OTHER
            bestCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkKind.WIFI
            bestCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkKind.CELLULAR
            else -> NetworkKind.OTHER
        }

        val physicalLp = bestPhysical?.let {
            try {
                manager.getLinkProperties(it)
            } catch (_: Exception) {
                null
            }
        }
        val activeLp = activeNet?.let {
            try {
                manager.getLinkProperties(it)
            } catch (_: Exception) {
                null
            }
        }

        val physicalHasGlobalIpv6 = physicalLp?.linkAddresses?.any { la ->
            val addr = la.address
            addr is Inet6Address && BaselineHash.isGlobalUnicastIpv6(addr.hostAddress ?: "")
        } == true

        val privateDnsActive = if (Build.VERSION.SDK_INT >= 28) {
            (physicalLp?.isPrivateDnsActive == true) || (activeLp?.isPrivateDnsActive == true)
        } else {
            false
        }

        val linkDnsIps = (physicalLp?.dnsServers ?: emptyList())
            .mapNotNull { addr -> addr.hostAddress?.let { BaselineHash.canonicalizeIp(it) } }
            .distinct()

        return NetworkState(
            networkKind = kind,
            hasNetwork = bestPhysical != null || vpnActive,
            vpnActive = vpnActive,
            physicalHasGlobalIpv6 = physicalHasGlobalIpv6,
            privateDnsActive = privateDnsActive,
            linkDnsIps = linkDnsIps
        )
    }

    companion object {
        private const val MAX_EVENTS = 500
    }
}
