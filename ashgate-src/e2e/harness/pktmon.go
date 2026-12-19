//go:build windows && e2e

package harness

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Packet is one captured packet, reduced to what the leak checks need.
type Packet struct {
	control string
	Time    time.Time `json:"time"`
	Proto   string    `json:"proto"` // tcp, udp, icmp, other
	Src     string    `json:"src"`
	Dst     string    `json:"dst"`
	SrcPort int       `json:"sport,omitempty"`
	DstPort int       `json:"dport,omitempty"`
	SYN     bool      `json:"syn,omitempty"`
	Flags   string    `json:"flags,omitempty"` // TCP flags, e.g. "FA" for FIN+ACK
	Payload int       `json:"payload,omitempty"`
	DNS     []string  `json:"dns,omitempty"` // query names
}

// DstIP parses Dst.
func (p Packet) DstIP() net.IP { return net.ParseIP(p.Dst) }

func (p Packet) String() string {
	s := fmt.Sprintf("%s %s %s:%d -> %s:%d", p.Time.Format("15:04:05.000"), p.Proto, p.Src, p.SrcPort, p.Dst, p.DstPort)
	if p.Flags != "" {
		s += " [" + p.Flags + "]"
	}
	if p.Payload > 0 {
		s += fmt.Sprintf(" %dB", p.Payload)
	}
	if len(p.DNS) > 0 {
		s += " dns=" + strings.Join(p.DNS, ",")
	}
	return s
}

var pktmonMu sync.Mutex

// Capture is one pktmon session: everything every network component of
// the runner sends and receives. Loopback never reaches a network card,
// so the tunnel itself (127.0.0.1) is not in it.
type Capture struct {
	marker  string
	stopped bool
	etl     string
	Name    string
	env     *Env
}

// StartCapture starts pktmon for one test phase.
func StartCapture(t testing.TB, env *Env, name string) (*Capture, error) {
	pktmonMu.Lock()
	c := &Capture{etl: env.Path("pcap", name+".etl"), Name: name, env: env}
	_, _ = Run("pktmon", "stop") // no active session is normal
	if out, err := Run("pktmon", "filter", "remove"); err != nil {
		pktmonMu.Unlock()
		return nil, fmt.Errorf("pktmon filter remove: %w: %s", err, out)
	}
	out, err := Run("pktmon", "start", "--capture", "--pkt-size", "0", "--file-name", c.etl, "--file-size", "256")
	if err != nil {
		pktmonMu.Unlock()
		return nil, fmt.Errorf("pktmon start: %v: %s", err, out)
	}
	// pktmon needs a moment before the first packet is logged.
	time.Sleep(1500 * time.Millisecond)
	t.Cleanup(func() {
		if !c.stopped {
			if _, err := c.Stop(); err != nil {
				t.Errorf("cleanup capture %s: %v", name, err)
			}
		}
	})
	marker, err := sendControl()
	if err != nil {
		c.stopped = true
		defer pktmonMu.Unlock()
		_, stopErr := Run("pktmon", "stop")
		return nil, errors.Join(fmt.Errorf("pktmon control: %w", err), stopErr, os.Remove(c.etl))
	}
	c.marker = marker
	return c, nil
}

// Link-local multicast stays on the LAN and is outside the tunnel and
// TEST-NET leak predicates, including in whole-computer mode.
const controlIP = "224.0.0.1"
const controlPort = 49199

func sendControl() (string, error) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(controlIP), Port: controlPort})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return "", err
	}
	if _, err := conn.Write(token); err != nil {
		return "", err
	}
	return string(token), nil
}

func checkControl(pkts []Packet, marker string) error {
	for _, p := range pkts {
		if marker != "" && p.control == marker {
			return nil
		}
	}
	return fmt.Errorf("pktmon: missing control datagram in %d packets", len(pkts))
}

// Stop ends the capture and returns its packets.
func (c *Capture) Stop() ([]Packet, error) {
	c.stopped = true
	defer pktmonMu.Unlock()
	endMarker, markerErr := sendControl()
	time.Sleep(1500 * time.Millisecond)
	if out, err := Run("pktmon", "stop"); err != nil {
		return nil, fmt.Errorf("pktmon stop: %v: %s", err, out)
	}
	pcap := strings.TrimSuffix(c.etl, ".etl") + ".pcapng"
	defer os.Remove(c.etl)
	defer os.Remove(pcap)
	out, err := Run("pktmon", "etl2pcap", c.etl, "--out", pcap)
	if err != nil {
		// Older builds call the command pcapng.
		out2, err2 := Run("pktmon", "pcapng", c.etl, "-o", pcap)
		if err2 != nil {
			return nil, fmt.Errorf("pktmon etl2pcap: %v: %s / %s", err, out, out2)
		}
	}
	pkts, err := ReadPcapng(pcap)
	// The raw capture holds the runner's own traffic; keep only the
	// summary as an artifact.
	if err != nil {
		return nil, err
	}
	c.env.WriteJSON(filepath.Join("pcap", c.Name+".json"), interesting(pkts))
	if err := checkControl(pkts, c.marker); err != nil {
		return nil, err
	}
	if markerErr != nil {
		return nil, fmt.Errorf("pktmon closing control: %w", markerErr)
	}
	if err := checkControl(pkts, endMarker); err != nil {
		return nil, fmt.Errorf("end of capture: %w", err)
	}
	return pkts, nil
}

// interesting keeps the packets a reader of the artifact cares about.
func interesting(pkts []Packet) []Packet {
	var out []Packet
	for _, p := range pkts {
		ip := p.DstIP()
		if ip != nil && (TestNet4.Contains(ip) || TestNet6.Contains(ip)) || len(p.DNS) > 0 || p.DstPort == 3478 {
			out = append(out, p)
		}
	}
	return out
}

// pcapgo can return io.EOF even inside a block (e.g. missing padding
// or trailer). Verify block boundaries before accepting EOF as success.
func validateBlocks(src io.Reader) error {
	r := bufio.NewReader(src)
	var order binary.ByteOrder
	for {
		var head [12]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			if err == io.EOF && order != nil {
				return nil
			}
			return fmt.Errorf("pcapng header: %w", err)
		}
		if binary.LittleEndian.Uint32(head[:4]) == 0x0a0d0d0a {
			switch binary.LittleEndian.Uint32(head[8:]) {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return fmt.Errorf("invalid pcapng byte order")
			}
		}
		if order == nil {
			return fmt.Errorf("missing pcapng section header")
		}
		size := order.Uint32(head[4:8])
		if size < 12 || size%4 != 0 {
			return fmt.Errorf("invalid pcapng block size %d", size)
		}
		trailer := head[8:]
		if size > 12 {
			if _, err := r.Discard(int(size) - 16); err != nil {
				return fmt.Errorf("pcapng block: %w", err)
			}
			if _, err := io.ReadFull(r, trailer); err != nil {
				return fmt.Errorf("pcapng trailer: %w", err)
			}
		}
		if order.Uint32(trailer) != size {
			return fmt.Errorf("pcapng block length mismatch")
		}
	}
}

// ReadPcapng parses a pcapng file.
func ReadPcapng(path string) ([]Packet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := validateBlocks(f); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	r, err := pcapgo.NewNgReader(f, pcapgo.NgReaderOptions{WantMixedLinkType: true})
	if err != nil {
		return nil, err
	}
	var out []Packet
	seen := map[dupKey]time.Time{}
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF && data == nil {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("pcapng packet: %w", err)
		}
		if ci.CaptureLength != ci.Length {
			return nil, fmt.Errorf("partial packet %d/%d", ci.CaptureLength, ci.Length)
		}
		intf, err := r.Interface(ci.InterfaceIndex)
		if err != nil {
			return nil, fmt.Errorf("pcapng interface: %w", err)
		}
		p, err := decode(data, intf.LinkType)
		if err != nil {
			return nil, fmt.Errorf("pcapng packet: %w", err)
		}
		if p.Dst != "" {
			p.Time = ci.Timestamp
			// pktmon logs one packet once per network component it passes;
			// keep the first sighting.
			k := dupKey{p.Proto, p.Src, p.Dst, p.SrcPort, p.DstPort, p.Flags, p.Payload, sum(data)}
			if t, ok := seen[k]; ok && p.Time.Sub(t) < 50*time.Millisecond {
				continue
			}
			seen[k] = p.Time
			out = append(out, p)
		}
	}
	return out, nil
}

type dupKey struct {
	proto, src, dst string
	sport, dport    int
	flags           string
	payload         int
	sum             uint32
}

// sum is a cheap fingerprint of the IP payload (headers may differ per component).
func sum(b []byte) uint32 {
	var h uint32 = 2166136261
	start := 0
	if len(b) > 34 {
		start = 34 // past Ethernet + a minimal IPv4 header
	}
	for _, c := range b[start:] {
		h = (h ^ uint32(c)) * 16777619
	}
	return h
}

func decode(data []byte, lt layers.LinkType) (Packet, error) {
	var first gopacket.Decoder = lt
	if lt == layers.LinkTypeRaw || lt == 101 {
		if len(data) > 0 && data[0]>>4 == 6 {
			first = layers.LayerTypeIPv6
		} else {
			first = layers.LayerTypeIPv4
		}
	}
	pk := gopacket.NewPacket(data, first, gopacket.Lazy)
	var p Packet
	switch {
	case pk.Layer(layers.LayerTypeIPv4) != nil:
		ip := pk.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		p.Src, p.Dst = ip.SrcIP.String(), ip.DstIP.String()
	case pk.Layer(layers.LayerTypeIPv6) != nil:
		ip := pk.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
		p.Src, p.Dst = ip.SrcIP.String(), ip.DstIP.String()
	default:
		if eth := pk.Layer(layers.LayerTypeEthernet); eth != nil {
			typ := eth.(*layers.Ethernet).EthernetType
			if typ != layers.EthernetTypeIPv4 && typ != layers.EthernetTypeIPv6 {
				return p, nil
			}
		}
		return p, fmt.Errorf("undecodable frame (link type %d)", lt)
	}
	p.Proto = "other"
	if l := pk.Layer(layers.LayerTypeTCP); l != nil {
		t := l.(*layers.TCP)
		p.Proto, p.SrcPort, p.DstPort = "tcp", int(t.SrcPort), int(t.DstPort)
		p.SYN = t.SYN && !t.ACK
		for _, f := range []struct {
			on bool
			c  string
		}{{t.SYN, "S"}, {t.FIN, "F"}, {t.RST, "R"}, {t.PSH, "P"}, {t.ACK, "A"}} {
			if f.on {
				p.Flags += f.c
			}
		}
		p.Payload = len(t.Payload)
	} else if l := pk.Layer(layers.LayerTypeUDP); l != nil {
		u := l.(*layers.UDP)
		p.Proto, p.SrcPort, p.DstPort = "udp", int(u.SrcPort), int(u.DstPort)
		if p.Dst == controlIP && p.DstPort == controlPort {
			p.control = string(u.Payload)
		}
	} else if pk.Layer(layers.LayerTypeICMPv4) != nil || pk.Layer(layers.LayerTypeICMPv6) != nil {
		p.Proto = "icmp"
	}
	if p.Proto == "other" && pk.ErrorLayer() != nil {
		return p, fmt.Errorf("decode transport: %w", pk.ErrorLayer().Error())
	}
	if p.SrcPort == 53 || p.DstPort == 53 {
		var payload []byte
		switch p.Proto {
		case "tcp":
			payload = pk.Layer(layers.LayerTypeTCP).(*layers.TCP).Payload
		case "udp":
			payload = pk.Layer(layers.LayerTypeUDP).(*layers.UDP).Payload
		}
		for len(payload) > 0 {
			msg := payload
			payload = nil
			if p.Proto == "tcp" {
				if len(msg) < 2 {
					return Packet{}, fmt.Errorf("short DNS length")
				}
				n := int(binary.BigEndian.Uint16(msg))
				if n > len(msg)-2 {
					return Packet{}, fmt.Errorf("incomplete DNS over TCP")
				}
				msg, payload = msg[2:2+n], msg[2+n:]
			}
			var d layers.DNS
			if err := d.DecodeFromBytes(msg, gopacket.NilDecodeFeedback); err != nil {
				return Packet{}, fmt.Errorf("decode DNS: %w", err)
			}
			for _, q := range d.Questions {
				p.DNS = append(p.DNS, strings.ToLower(string(q.Name)))
			}
		}
	}
	return p, nil
}

// Filter returns the packets that match fn.
func Filter(pkts []Packet, fn func(Packet) bool) []Packet {
	var out []Packet
	for _, p := range pkts {
		if fn(p) {
			out = append(out, p)
		}
	}
	return out
}

// ToTestNet matches packets sent to the documentation ranges, except the
// given addresses (for example the control app's own direct target).
func ToTestNet(except ...string) func(Packet) bool {
	skip := map[string]bool{}
	for _, e := range except {
		skip[e] = true
	}
	return func(p Packet) bool {
		ip := p.DstIP()
		if ip == nil || skip[ip.String()] {
			return false
		}
		return TestNet4.Contains(ip) || TestNet6.Contains(ip)
	}
}

// DNSFor matches DNS packets that ask for a name containing marker.
func DNSFor(marker string) func(Packet) bool {
	marker = strings.ToLower(marker)
	return func(p Packet) bool {
		for _, n := range p.DNS {
			if strings.Contains(n, marker) {
				return true
			}
		}
		return false
	}
}

// Brief formats at most n packets for an error message.
func Brief(pkts []Packet, n int) string {
	var b strings.Builder
	for i, p := range pkts {
		if i == n {
			fmt.Fprintf(&b, "\n  … and %d more", len(pkts)-n)
			break
		}
		b.WriteString("\n  " + p.String())
	}
	return b.String()
}

// SockWatch polls the sockets of some processes while a phase runs, so a
// short direct connection of ashgate.exe is still seen.
type SockWatch struct {
	stop chan struct{}
	done chan struct{}
	mu   sync.Mutex
	err  error
	seen map[string]Sock
}

// WatchSockets starts polling the sockets of pids every 100 ms.
func WatchSockets(pids ...uint32) *SockWatch {
	w := &SockWatch{stop: make(chan struct{}), done: make(chan struct{}), seen: map[string]Sock{}}
	go func() {
		defer close(w.done)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			socks, err := SocketsOf(pids...)
			if err != nil {
				w.err = err
				return
			}
			for _, s := range socks {
				if s.Proto != "tcp" || s.State == TCPListen || s.Remote == nil || s.Remote.IsUnspecified() {
					continue
				}
				k := fmt.Sprintf("%s:%d", s.Remote, s.RPort)
				w.mu.Lock()
				w.seen[k] = s
				w.mu.Unlock()
			}
			select {
			case <-w.stop:
				return
			case <-t.C:
			}
		}
	}()
	return w
}

// Stop ends the watch and returns every remote endpoint seen.
func (w *SockWatch) Stop() ([]Sock, error) {
	close(w.stop)
	<-w.done
	if w.err != nil {
		return nil, w.err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]Sock, 0, len(w.seen))
	for _, s := range w.seen {
		out = append(out, s)
	}
	return out, nil
}
