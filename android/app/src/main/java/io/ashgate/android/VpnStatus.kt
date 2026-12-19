package io.ashgate.android

import io.ashgate.android.TunnelService.State

internal enum class ProxyStatus { STOPPED, STARTING, RUNNING, CHECK_FAILED }
internal enum class Lockdown { ENABLED, DISABLED, UNKNOWN }

internal data class VpnStatus(
    val interfaceUp: Boolean,
    val proxy: ProxyStatus,
    val alwaysOn: Boolean?,
    val lockdown: Lockdown,
)

// A retained TUN and Always-on each say nothing about Android's lockdown policy.
internal fun vpnStatus(
    state: State,
    hasTun: Boolean,
    checkFailed: Boolean,
    alwaysOn: Boolean?,
    lockdown: Boolean?,
): VpnStatus {
    val up = state != State.OFF && hasTun
    val proxy = when (state) {
        State.OFF, State.BLOCKED -> ProxyStatus.STOPPED
        State.STARTING -> ProxyStatus.STARTING
        State.ON -> if (!up || checkFailed) ProxyStatus.CHECK_FAILED else ProxyStatus.RUNNING
    }
    val policy = when (lockdown) {
        true -> Lockdown.ENABLED
        false -> Lockdown.DISABLED
        null -> Lockdown.UNKNOWN
    }
    return VpnStatus(up, proxy, alwaysOn, policy)
}
