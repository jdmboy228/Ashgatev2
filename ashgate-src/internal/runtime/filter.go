package runtime

import (
	"fmt"
	"net"
)

// netFilter is the WinDivert filter of the network handle. It leaves out:
//   - loopback traffic except the relay's replies (TCP from a relay port), so
//     local connections such as VLESS SOCKS ports never cross user mode;
//   - IPv4 multicast/limited broadcast (224.0.0.0/4 and 255.255.255.255) and
//     IPv6 multicast (ff00::/8), which the engine always passes unchanged
//     (destinationBypass) and which WinDivert/WFP cannot reliably reinject
//     outbound (notably DHCP broadcast 255.255.255.255:67);
//   - DHCPv4 (UDP 68 -> 67) and DHCPv6 (UDP 546 -> 547), so both broadcast and
//     unicast lease discovery/renewal stay in the kernel path.
func netFilter(relay4, relay6 uint16) string {
	relay := fmt.Sprintf("(tcp and tcp.SrcPort == %d)", relay4)
	if relay6 != relay4 {
		relay += fmt.Sprintf(" or (tcp and tcp.SrcPort == %d)", relay6)
	}
	return "outbound and !impostor and (!loopback or " + relay + ") and " +
		"((ip and ip.DstAddr < 224.0.0.0) or (ipv6 and ipv6.DstAddr < ff00::)) and " +
		"(tcp or (udp and (udp.SrcPort != 68 or udp.DstPort != 67) and (udp.SrcPort != 546 or udp.DstPort != 547)))"
}

// Block public traffic the TCP/UDP relay cannot represent. Keep local
// control traffic (including IPv6 neighbour discovery) outside the tunnel.
const unsupportedFilter = "outbound and !loopback and !tcp and !udp and (" +
	"(ip and ip.DstAddr < 224.0.0.0 and " +
	"(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and " +
	"(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and " +
	"(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and " +
	"(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and " +
	"(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)) or " +
	"(ipv6 and ipv6.DstAddr > ::1 and ipv6.DstAddr < ff00:: and " +
	"(ipv6.DstAddr < fc00:: or ipv6.DstAddr >= fe00::) and " +
	"(ipv6.DstAddr < fe80:: or ipv6.DstAddr >= fec0::)))"

// flowFilter subscribes LayerFlow to both flow creation and deletion so the
// resolver retires exact-IP entries when flows end.
const flowFilter = "(tcp or udp) and (event == ESTABLISHED or event == DELETED)"

// relayPort is the port of a relay address such as 127.0.0.1:34010, read
// as the config and the engine read it.
func relayPort(addr string) (uint16, error) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	n, err := net.LookupPort("tcp", p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("неверный порт приёмника %q", addr)
	}
	return uint16(n), nil
}
