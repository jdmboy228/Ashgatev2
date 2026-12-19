//go:build windows && e2e

package harness

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestCaptureEvidence(t *testing.T) {
	var trace bytes.Buffer
	writer, err := pcapgo.NewNgWriter(&trace, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	const marker = "unique-marker"
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{1, 0, 94, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 1, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 168, 0, 1), DstIP: net.ParseIP(controlIP)},
		&layers.UDP{SrcPort: 49999, DstPort: controlPort}, gopacket.Payload(marker))
	if err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) {
		t.Helper()
		if err := writer.WritePacket(gopacket.CaptureInfo{Length: len(data), CaptureLength: len(data)}, data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "evidence.pcapng")
	read := func(data []byte) ([]Packet, error) {
		t.Helper()
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return ReadPcapng(file)
	}
	write(buf.Bytes())
	pkts, err := read(trace.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkControl(pkts, marker); err != nil {
		t.Fatal(err)
	}
	if checkControl(pkts, "different") == nil || checkControl(nil, marker) == nil {
		t.Fatal("accepted missing control")
	}
	write(buf.Bytes())
	for _, n := range []int{1, 4, 20} {
		if pkts, err := read(trace.Bytes()[:trace.Len()-n]); err == nil || pkts != nil {
			t.Fatalf("accepted partial trace missing %d bytes", n)
		}
	}
	write([]byte{1, 2, 3})
	if pkts, err := read(trace.Bytes()); err == nil || pkts != nil {
		t.Fatal("accepted malformed packet after valid evidence")
	}
}
