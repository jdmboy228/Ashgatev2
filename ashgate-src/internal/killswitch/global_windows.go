package killswitch

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// One filter per interval keeps WFP's OR support optional. DNS needs its
// own filters because Windows often sends queries to a LAN gateway.
type globalScope struct {
	lo, hi netip.Addr
	port   uint16
}

var globalScopes = map[string]globalScope{
	"dns": {port: 53}, "dot": {port: 853},
	"v4-0": interval("0.0.0.0", "9.255.255.255"),
	"v4-1": interval("11.0.0.0", "126.255.255.255"),
	"v4-2": interval("128.0.0.0", "169.253.255.255"),
	"v4-3": interval("169.255.0.0", "172.15.255.255"),
	"v4-4": interval("172.32.0.0", "192.167.255.255"),
	"v4-5": interval("192.169.0.0", "223.255.255.255"),
	"v6-0": interval("::2", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
	"v6-1": interval("fe00::", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
	"v6-2": interval("fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
}

func interval(lo, hi string) globalScope {
	return globalScope{lo: netip.MustParseAddr(lo), hi: netip.MustParseAddr(hi)}
}

var (
	remoteIP   = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	remotePort = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	ownAppID   = sync.OnceValues(func() ([]byte, error) {
		p, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return appIDFromPath(p)
	})
)

const (
	fwpMatchNotEqual = 10
	fwpMatchRange    = 5
	fwpRangeType     = 0x102
	fwpUint16        = 2
	fwpByteArray16   = 11
)

// Keep both levels of FWP_RANGE0 storage live across FwpmFilterAdd0.
type addressRange struct {
	bounds [2]fwpValue0
	ips    [2][16]byte
}

func (g globalScope) condition(r *addressRange) fwpmFilterCondition0 {
	if g.port != 0 {
		return fwpmFilterCondition0{fieldKey: remotePort, matchType: fwpMatchEqual, conditionValue: fwpValue0{typ: fwpUint16, value: uintptr(g.port)}}
	}
	for i, ip := range []netip.Addr{g.lo, g.hi} {
		if ip.Is4() {
			a := ip.As4()
			r.bounds[i] = fwpValue0{typ: fwpUint32, value: uintptr(binary.BigEndian.Uint32(a[:]))}
		} else {
			r.ips[i] = ip.As16()
			r.bounds[i] = fwpValue0{typ: fwpByteArray16, value: uintptr(unsafe.Pointer(&r.ips[i]))}
		}
	}
	return fwpmFilterCondition0{fieldKey: remoteIP, matchType: fwpMatchRange, conditionValue: fwpValue0{typ: fwpRangeType, value: uintptr(unsafe.Pointer(&r.bounds))}}
}

func (g globalScope) matches(c *fwpmFilterCondition0) bool {
	v := &c.conditionValue
	if g.port != 0 {
		return c.fieldKey == remotePort && c.matchType == fwpMatchEqual && v.typ == fwpUint16 && uint16(v.value) == g.port
	}
	if c.fieldKey != remoteIP || c.matchType != fwpMatchRange || v.typ != fwpRangeType || v.value == 0 {
		return false
	}
	bounds := (*[2]fwpValue0)(cPtr(&v.value))
	for i, ip := range []netip.Addr{g.lo, g.hi} {
		b := &bounds[i]
		if ip.Is4() {
			a := ip.As4()
			if b.typ != fwpUint32 || uint32(b.value) != binary.BigEndian.Uint32(a[:]) {
				return false
			}
		} else if b.typ != fwpByteArray16 || b.value == 0 || *(*[16]byte)(cPtr(&b.value)) != ip.As16() {
			return false
		}
	}
	return true
}
