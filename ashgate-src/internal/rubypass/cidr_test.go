package rubypass

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func encodeTestV4(ranges [][2]string) []byte {
	buf := make([]byte, len(ranges)*8)
	for i, r := range ranges {
		s := netip.MustParseAddr(r[0]).As4()
		e := netip.MustParseAddr(r[1]).As4()
		copy(buf[i*8:i*8+4], s[:])
		copy(buf[i*8+4:i*8+8], e[:])
	}
	return buf
}

func encodeTestV6(ranges [][2]string) []byte {
	buf := make([]byte, len(ranges)*32)
	for i, r := range ranges {
		s := netip.MustParseAddr(r[0]).As16()
		e := netip.MustParseAddr(r[1]).As16()
		copy(buf[i*32:i*32+16], s[:])
		copy(buf[i*32+16:i*32+32], e[:])
	}
	return buf
}

func TestEmbeddedTablesAndPublicAPI(t *testing.T) {
	v4Count, v6Count := Stats()
	if v4Count < 3 || v6Count < 1 {
		t.Fatalf("unexpected embedded stats: v4=%d v6=%d", v4Count, v6Count)
	}

	// Known seed RU ranges: 77.88.0.0/18, 87.250.224.0/19, 95.163.0.0/16, 2a02:6b8::/32
	insideV4 := []string{
		"77.88.0.0",
		"77.88.8.8",
		"77.88.63.255",
		"87.250.224.0",
		"87.250.255.255",
		"95.163.0.0",
		"95.163.255.255",
	}
	for _, s := range insideV4 {
		ip := net.ParseIP(s)
		addr := netip.MustParseAddr(s)
		b4 := addr.As4()
		mapped := netip.AddrFrom16([16]byte{
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
			b4[0], b4[1], b4[2], b4[3],
		})
		if !ContainsIP(ip) {
			t.Errorf("ContainsIP(%s) = false, want true", s)
		}
		if !ContainsAddr(addr) {
			t.Errorf("ContainsAddr(%s) = false, want true", s)
		}
		if !ContainsAddr(mapped) {
			t.Errorf("ContainsAddr(::ffff:%s) = false, want true", s)
		}
		if !ContainsBytes(b4[:]) {
			t.Errorf("ContainsBytes(%s) = false, want true", s)
		}
		mappedBytes := mapped.As16()
		if !ContainsBytes(mappedBytes[:]) {
			t.Errorf("ContainsBytes(::ffff:%s) = false, want true", s)
		}
	}

	insideV6 := []string{
		"2a02:6b8::",
		"2a02:6b8::feed:0ff",
		"2a02:6b8:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for _, s := range insideV6 {
		ip := net.ParseIP(s)
		addr := netip.MustParseAddr(s)
		b16 := addr.As16()
		if !ContainsIP(ip) {
			t.Errorf("ContainsIP(%s) = false, want true", s)
		}
		if !ContainsAddr(addr) {
			t.Errorf("ContainsAddr(%s) = false, want true", s)
		}
		if !ContainsBytes(b16[:]) {
			t.Errorf("ContainsBytes(%s) = false, want true", s)
		}
	}

	outside := []string{
		"77.87.255.255",
		"77.88.64.0",
		"8.8.8.8",
		"1.1.1.1",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.1.1",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"2a02:6b7:ffff:ffff:ffff:ffff:ffff:ffff",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range outside {
		ip := net.ParseIP(s)
		addr := netip.MustParseAddr(s)
		if ContainsIP(ip) {
			t.Errorf("ContainsIP(%s) = true, want false", s)
		}
		if ContainsAddr(addr) {
			t.Errorf("ContainsAddr(%s) = true, want false", s)
		}
		if ContainsBytes(addr.AsSlice()) {
			t.Errorf("ContainsBytes(%s) = true, want false", s)
		}
	}

	if ContainsIP(nil) {
		t.Error("ContainsIP(nil) = true, want false")
	}
	if ContainsIP(net.IP{1, 2, 3}) {
		t.Error("ContainsIP(3 bytes) = true, want false")
	}
	if ContainsAddr(netip.Addr{}) {
		t.Error("ContainsAddr(invalid) = true, want false")
	}
	if ContainsBytes(nil) || ContainsBytes([]byte{}) || ContainsBytes([]byte{1, 2, 3}) || ContainsBytes(make([]byte, 17)) {
		t.Error("ContainsBytes accepted invalid slice")
	}

	if all := AllCIDRs(); len(all) != len(V4CIDRs())+len(V6CIDRs()) || len(all) == 0 {
		t.Errorf("AllCIDRs length mismatch: all=%d v4=%d v6=%d", len(all), len(V4CIDRs()), len(V6CIDRs()))
	}
}

// TestEmbeddedSnapshotValid guards the generated RIPE NCC RU snapshot: it must
// carry a realistic number of ranges and answer well-known addresses.
func TestEmbeddedSnapshotValid(t *testing.T) {
	v4Ranges, v6Ranges := Stats()
	if v4Ranges <= 1000 {
		t.Errorf("Stats() v4Ranges = %d, want > 1000", v4Ranges)
	}
	if v6Ranges <= 200 {
		t.Errorf("Stats() v6Ranges = %d, want > 200", v6Ranges)
	}

	russian := []string{
		"77.88.8.8",          // Yandex DNS
		"87.250.250.242",     // Yandex
		"95.163.248.1",       // VK / Mail
		"194.85.61.76",       // RU allocation
		"2a02:6b8::feed:0ff", // Yandex IPv6
	}
	for _, s := range russian {
		if !ContainsAddr(netip.MustParseAddr(s)) {
			t.Errorf("ContainsAddr(%s) = false, want true", s)
		}
	}

	nonRussian := []string{
		"1.1.1.1",
		"8.8.8.8",
		"9.9.9.9",
		"2606:4700:4700::1111",
		"127.0.0.1",
		"192.168.1.1",
		"10.0.0.1",
	}
	for _, s := range nonRussian {
		if ContainsAddr(netip.MustParseAddr(s)) {
			t.Errorf("ContainsAddr(%s) = true, want false", s)
		}
	}

	v4 := V4CIDRs()
	if len(v4) == 0 {
		t.Fatal("V4CIDRs() is empty")
	}
	for _, c := range v4 {
		if _, err := netip.ParsePrefix(c); err != nil {
			t.Fatalf("V4CIDRs() returned invalid prefix %q: %v", c, err)
		}
	}
	v6 := V6CIDRs()
	if len(v6) == 0 {
		t.Fatal("V6CIDRs() is empty")
	}
	for _, c := range v6 {
		if _, err := netip.ParsePrefix(c); err != nil {
			t.Fatalf("V6CIDRs() returned invalid prefix %q: %v", c, err)
		}
	}
}

func TestNewRangeSetValidation(t *testing.T) {
	if _, err := NewRangeSet([]byte{1, 2, 3}, nil); err == nil {
		t.Error("expected error for non-multiple-of-8 v4 buffer")
	}
	if _, err := NewRangeSet(nil, []byte{1, 2, 3}); err == nil {
		t.Error("expected error for non-multiple-of-32 v6 buffer")
	}
	if _, err := NewRangeSet(encodeTestV4([][2]string{{"1.0.0.10", "1.0.0.5"}}), nil); err == nil {
		t.Error("expected error for v4 start > end")
	}
	if _, err := NewRangeSet(encodeTestV4([][2]string{{"1.0.0.0", "1.0.0.10"}, {"1.0.0.10", "1.0.0.20"}}), nil); err == nil {
		t.Error("expected error for overlapping v4 ranges")
	}
	if _, err := NewRangeSet(nil, encodeTestV6([][2]string{{"2001:db8::10", "2001:db8::5"}})); err == nil {
		t.Error("expected error for v6 start > end")
	}
	if _, err := NewRangeSet(nil, encodeTestV6([][2]string{{"2001:db8::1", "2001:db8::10"}, {"2001:db8::5", "2001:db8::20"}})); err == nil {
		t.Error("expected error for overlapping v6 ranges")
	}
}

func TestRangeSetBoundaries(t *testing.T) {
	rs, err := NewRangeSet(
		encodeTestV4([][2]string{
			{"0.0.0.0", "0.0.0.0"},                 // /32 at 0
			{"1.0.0.1", "1.0.0.4"},                 // unaligned range
			{"10.0.0.0", "10.0.0.127"},             // adjacent range 1
			{"10.0.0.128", "10.0.0.255"},           // adjacent range 2
			{"192.0.2.42", "192.0.2.42"},           // single-IP /32
			{"255.255.255.254", "255.255.255.255"}, // /31 at max uint32
		}),
		encodeTestV6([][2]string{
			{"::", "::"}, // /128 at 0
			{"2001:db8::1", "2001:db8::4"},
			{"2001:db8:1::", "2001:db8:1:7fff:ffff:ffff:ffff:ffff"},
			{"2001:db8:1:8000::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff"},
			{"2001:db8:2::42", "2001:db8:2::42"}, // single-IP /128
			{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		}),
	)
	if err != nil {
		t.Fatalf("NewRangeSet failed: %v", err)
	}

	v4Cases := []struct {
		ip   string
		want bool
	}{
		{"0.0.0.0", true},
		{"0.0.0.1", false},
		{"1.0.0.0", false},
		{"1.0.0.1", true},
		{"1.0.0.2", true},
		{"1.0.0.4", true},
		{"1.0.0.5", false},
		{"9.255.255.255", false},
		{"10.0.0.0", true},
		{"10.0.0.127", true},
		{"10.0.0.128", true},
		{"10.0.0.255", true},
		{"10.0.1.0", false},
		{"192.0.2.41", false},
		{"192.0.2.42", true},
		{"192.0.2.43", false},
		{"255.255.255.253", false},
		{"255.255.255.254", true},
		{"255.255.255.255", true},
	}
	for _, tc := range v4Cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := rs.ContainsAddr(addr); got != tc.want {
			t.Errorf("rs.ContainsAddr(%s) = %v, want %v", tc.ip, got, tc.want)
		}
		if got := rs.ContainsIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("rs.ContainsIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
		b4 := addr.As4()
		if got := rs.ContainsBytes(b4[:]); got != tc.want {
			t.Errorf("rs.ContainsBytes(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	v6Cases := []struct {
		ip   string
		want bool
	}{
		{"::", true},
		{"::1", false},
		{"2001:db8::", false},
		{"2001:db8::1", true},
		{"2001:db8::4", true},
		{"2001:db8::5", false},
		{"2001:db8:0:ffff:ffff:ffff:ffff:ffff", false},
		{"2001:db8:1::", true},
		{"2001:db8:1:7fff:ffff:ffff:ffff:ffff", true},
		{"2001:db8:1:8000::", true},
		{"2001:db8:1:ffff:ffff:ffff:ffff:ffff", true},
		{"2001:db8:2::", false},
		{"2001:db8:2::41", false},
		{"2001:db8:2::42", true},
		{"2001:db8:2::43", false},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd", false},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", true},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true},
	}
	for _, tc := range v6Cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := rs.ContainsAddr(addr); got != tc.want {
			t.Errorf("rs.ContainsAddr(%s) = %v, want %v", tc.ip, got, tc.want)
		}
		if got := rs.ContainsIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("rs.ContainsIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
		b16 := addr.As16()
		if got := rs.ContainsBytes(b16[:]); got != tc.want {
			t.Errorf("rs.ContainsBytes(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	wantV4CIDRs := []string{
		"0.0.0.0/32",
		"1.0.0.1/32",
		"1.0.0.2/31",
		"1.0.0.4/32",
		"10.0.0.0/24", // coalesced adjacent ranges
		"192.0.2.42/32",
		"255.255.255.254/31",
	}
	if got := rs.V4CIDRs(); !reflect.DeepEqual(got, wantV4CIDRs) {
		t.Errorf("V4CIDRs() = %v, want %v", got, wantV4CIDRs)
	}

	wantV6CIDRs := []string{
		"::/128",
		"2001:db8::1/128",
		"2001:db8::2/127",
		"2001:db8::4/128",
		"2001:db8:1::/48", // coalesced adjacent ranges
		"2001:db8:2::42/128",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
	}
	if got := rs.V6CIDRs(); !reflect.DeepEqual(got, wantV6CIDRs) {
		t.Errorf("V6CIDRs() = %v, want %v", got, wantV6CIDRs)
	}
}

func TestFullSpaceCIDRDecomposition(t *testing.T) {
	rs, err := NewRangeSet(
		encodeTestV4([][2]string{{"0.0.0.0", "255.255.255.255"}}),
		encodeTestV6([][2]string{{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}}),
	)
	if err != nil {
		t.Fatalf("NewRangeSet failed: %v", err)
	}
	if got := rs.V4CIDRs(); !reflect.DeepEqual(got, []string{"0.0.0.0/0"}) {
		t.Errorf("full v4 CIDRs = %v, want [0.0.0.0/0]", got)
	}
	if got := rs.V6CIDRs(); !reflect.DeepEqual(got, []string{"::/0"}) {
		t.Errorf("full v6 CIDRs = %v, want [::/0]", got)
	}
}

func TestV4CIDRsExactRoundTrip(t *testing.T) {
	// Test arbitrary unaligned IPv4 ranges and brute-force check every address
	// in [198.51.100.0 .. 198.51.100.255].
	ranges := [][2]string{
		{"198.51.100.3", "198.51.100.250"},
	}
	rs, err := NewRangeSet(encodeTestV4(ranges), nil)
	if err != nil {
		t.Fatalf("NewRangeSet failed: %v", err)
	}
	cidrs := rs.V4CIDRs()
	var prefixes []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", c, err)
		}
		prefixes = append(prefixes, p)
	}

	base := uint32(198)<<24 | uint32(51)<<16 | uint32(100)<<8
	for i := uint32(0); i < 256; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+i)
		addr := netip.AddrFrom4(b)

		inRS := rs.ContainsAddr(addr)
		matches := 0
		for _, p := range prefixes {
			if p.Contains(addr) {
				matches++
			}
		}
		if inRS && matches != 1 {
			t.Fatalf("addr %s in RangeSet but matched %d prefixes (%v)", addr, matches, cidrs)
		}
		if !inRS && matches != 0 {
			t.Fatalf("addr %s not in RangeSet but matched %d prefixes (%v)", addr, matches, cidrs)
		}
	}
}

func TestZeroAllocLookups(t *testing.T) {
	addrV4 := netip.MustParseAddr("77.88.8.8")
	addrV6 := netip.MustParseAddr("2a02:6b8::feed:0ff")
	addrMapped := netip.MustParseAddr("::ffff:77.88.8.8")
	ipV4 := net.IP{77, 88, 8, 8}
	ipV6 := net.ParseIP("2a02:6b8::feed:0ff")
	rawV4 := addrV4.As4()
	rawV6 := addrV6.As16()
	rawMapped := addrMapped.As16()

	checks := []struct {
		name string
		fn   func()
	}{
		{"ContainsAddr(v4)", func() { _ = ContainsAddr(addrV4) }},
		{"ContainsAddr(v6)", func() { _ = ContainsAddr(addrV6) }},
		{"ContainsAddr(mapped)", func() { _ = ContainsAddr(addrMapped) }},
		{"ContainsBytes(v4)", func() { _ = ContainsBytes(rawV4[:]) }},
		{"ContainsBytes(v6)", func() { _ = ContainsBytes(rawV6[:]) }},
		{"ContainsBytes(mapped)", func() { _ = ContainsBytes(rawMapped[:]) }},
		{"ContainsIP(v4)", func() { _ = ContainsIP(ipV4) }},
		{"ContainsIP(v6)", func() { _ = ContainsIP(ipV6) }},
	}

	for _, c := range checks {
		allocs := testing.AllocsPerRun(100, c.fn)
		if allocs != 0 {
			t.Errorf("%s allocated %.1f times per run, want 0", c.name, allocs)
		}
	}
}
