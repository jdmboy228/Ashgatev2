// Package rubypass provides offline matching for Russian IP ranges, domain
// suffixes, software publishers, and desktop applications so Russian traffic
// can bypass the proxy tunnel without external GeoIP databases.
package rubypass

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
)

//go:generate go run ./gen

var (
	//go:embed ru_v4.bin
	defaultV4Raw []byte

	//go:embed ru_v6.bin
	defaultV6Raw []byte

	defaultSet *RangeSet
)

func init() {
	var err error
	defaultSet, err = NewRangeSet(defaultV4Raw, defaultV6Raw)
	if err != nil {
		panic(fmt.Sprintf("rubypass: invalid embedded CIDR tables: %v", err))
	}
}

const (
	v4EntrySize = 8
	v6EntrySize = 32
)

type v4Range struct {
	start uint32
	end   uint32
}

type uint128 struct {
	hi uint64
	lo uint64
}

type v6Range struct {
	start uint128
	end   uint128
}

// RangeSet holds sorted, non-overlapping inclusive IPv4 and IPv6 ranges for
// zero-allocation binary search lookups.
type RangeSet struct {
	v4 []v4Range
	v6 []v6Range
}

// NewRangeSet parses raw binary IPv4 and IPv6 range tables.
//
// Format:
//   - v4Raw: sequence of 8-byte entries [start uint32 BE][end uint32 BE]
//   - v6Raw: sequence of 32-byte entries [start 16B BE][end 16B BE]
//
// Ranges must be sorted and non-overlapping with start <= end.
func NewRangeSet(v4Raw, v6Raw []byte) (*RangeSet, error) {
	if len(v4Raw)%v4EntrySize != 0 {
		return nil, fmt.Errorf("v4 table length %d is not a multiple of %d", len(v4Raw), v4EntrySize)
	}
	if len(v6Raw)%v6EntrySize != 0 {
		return nil, fmt.Errorf("v6 table length %d is not a multiple of %d", len(v6Raw), v6EntrySize)
	}

	v4 := make([]v4Range, len(v4Raw)/v4EntrySize)
	for i := range v4 {
		off := i * v4EntrySize
		r := v4Range{
			start: binary.BigEndian.Uint32(v4Raw[off : off+4]),
			end:   binary.BigEndian.Uint32(v4Raw[off+4 : off+8]),
		}
		if r.start > r.end {
			return nil, fmt.Errorf("v4 entry %d has start > end (%08x > %08x)", i, r.start, r.end)
		}
		if i > 0 && r.start <= v4[i-1].end {
			return nil, fmt.Errorf("v4 entry %d overlaps or is out of order", i)
		}
		v4[i] = r
	}

	v6 := make([]v6Range, len(v6Raw)/v6EntrySize)
	for i := range v6 {
		off := i * v6EntrySize
		r := v6Range{
			start: uint128FromBytes(v6Raw[off : off+16]),
			end:   uint128FromBytes(v6Raw[off+16 : off+32]),
		}
		if cmp128(r.start, r.end) > 0 {
			return nil, fmt.Errorf("v6 entry %d has start > end", i)
		}
		if i > 0 && cmp128(r.start, v6[i-1].end) <= 0 {
			return nil, fmt.Errorf("v6 entry %d overlaps or is out of order", i)
		}
		v6[i] = r
	}

	return &RangeSet{v4: v4, v6: v6}, nil
}

// ContainsIP reports whether ip falls within any range in the embedded RU
// tables. It handles IPv4, IPv4-mapped IPv6, and IPv6, and returns false for
// nil, loopback, private, and link-local addresses.
func ContainsIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		u := binary.BigEndian.Uint32(v4)
		if isNonRoutableV4(u) {
			return false
		}
		return defaultSet.containsV4(u)
	}
	if len(ip) != net.IPv6len {
		return false
	}
	u := uint128FromBytes(ip)
	if isNonRoutableV6(u) {
		return false
	}
	return defaultSet.containsV6(u)
}

// ContainsAddr performs a zero-allocation lookup for addr in the embedded RU
// tables, unmapping IPv4-mapped IPv6 addresses and rejecting loopback,
// private, and link-local addresses.
func ContainsAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		u := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if isNonRoutableV4(u) {
			return false
		}
		return defaultSet.containsV4(u)
	}
	b := addr.As16()
	u := uint128FromBytes(b[:])
	if isNonRoutableV6(u) {
		return false
	}
	return defaultSet.containsV6(u)
}

// ContainsBytes performs a zero-allocation lookup for a raw 4-byte IPv4 or
// 16-byte IPv6 (including IPv4-mapped IPv6) slice in the embedded RU tables.
func ContainsBytes(b []byte) bool {
	switch len(b) {
	case net.IPv4len:
		u := binary.BigEndian.Uint32(b)
		if isNonRoutableV4(u) {
			return false
		}
		return defaultSet.containsV4(u)
	case net.IPv6len:
		if isV4MappedV6(b) {
			u := binary.BigEndian.Uint32(b[12:16])
			if isNonRoutableV4(u) {
				return false
			}
			return defaultSet.containsV4(u)
		}
		u := uint128FromBytes(b)
		if isNonRoutableV6(u) {
			return false
		}
		return defaultSet.containsV6(u)
	default:
		return false
	}
}

// Stats returns the number of IPv4 and IPv6 inclusive ranges in the embedded
// RU tables.
func Stats() (v4Ranges, v6Ranges int) {
	return defaultSet.Stats()
}

// V4CIDRs returns the embedded IPv4 ranges decomposed into minimal exact CIDR
// strings.
func V4CIDRs() []string {
	return defaultSet.V4CIDRs()
}

// V6CIDRs returns the embedded IPv6 ranges decomposed into minimal exact CIDR
// strings.
func V6CIDRs() []string {
	return defaultSet.V6CIDRs()
}

// AllCIDRs returns all embedded IPv4 and IPv6 ranges decomposed into minimal
// exact CIDR strings.
func AllCIDRs() []string {
	return defaultSet.AllCIDRs()
}

// ContainsIP reports whether ip falls within any range in s.
func (s *RangeSet) ContainsIP(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return s.containsV4(binary.BigEndian.Uint32(v4))
	}
	if len(ip) != net.IPv6len {
		return false
	}
	return s.containsV6(uint128FromBytes(ip))
}

// ContainsAddr performs a zero-allocation lookup for addr in s using
// netip.Addr.Unmap().
func (s *RangeSet) ContainsAddr(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		u := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		return s.containsV4(u)
	}
	b := addr.As16()
	return s.containsV6(uint128FromBytes(b[:]))
}

// ContainsBytes performs a zero-allocation lookup for a raw 4-byte or 16-byte
// IP slice in s.
func (s *RangeSet) ContainsBytes(b []byte) bool {
	if s == nil {
		return false
	}
	switch len(b) {
	case net.IPv4len:
		return s.containsV4(binary.BigEndian.Uint32(b))
	case net.IPv6len:
		if isV4MappedV6(b) {
			return s.containsV4(binary.BigEndian.Uint32(b[12:16]))
		}
		return s.containsV6(uint128FromBytes(b))
	default:
		return false
	}
}

// Stats returns the number of IPv4 and IPv6 ranges in s.
func (s *RangeSet) Stats() (v4Ranges, v6Ranges int) {
	if s == nil {
		return 0, 0
	}
	return len(s.v4), len(s.v6)
}

// V4CIDRs returns s's IPv4 ranges decomposed into minimal exact CIDR strings.
func (s *RangeSet) V4CIDRs() []string {
	if s == nil || len(s.v4) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.v4))
	cur := s.v4[0]
	for i := 1; i < len(s.v4); i++ {
		next := s.v4[i]
		if cur.end != ^uint32(0) && cur.end+1 == next.start {
			cur.end = next.end
			continue
		}
		out = appendV4CIDRs(out, cur.start, cur.end)
		cur = next
	}
	return appendV4CIDRs(out, cur.start, cur.end)
}

// V6CIDRs returns s's IPv6 ranges decomposed into minimal exact CIDR strings.
func (s *RangeSet) V6CIDRs() []string {
	if s == nil || len(s.v6) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.v6))
	cur := s.v6[0]
	for i := 1; i < len(s.v6); i++ {
		next := s.v6[i]
		if !isMax128(cur.end) && addOne128(cur.end) == next.start {
			cur.end = next.end
			continue
		}
		out = appendV6CIDRs(out, cur.start, cur.end)
		cur = next
	}
	return appendV6CIDRs(out, cur.start, cur.end)
}

// AllCIDRs returns all IPv4 and IPv6 ranges in s decomposed into minimal
// exact CIDR strings.
func (s *RangeSet) AllCIDRs() []string {
	v4 := s.V4CIDRs()
	v6 := s.V6CIDRs()
	if len(v4) == 0 && len(v6) == 0 {
		return nil
	}
	out := make([]string, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	return out
}

func (s *RangeSet) containsV4(ip uint32) bool {
	lo, hi := 0, len(s.v4)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		r := s.v4[mid]
		if ip < r.start {
			hi = mid
		} else if ip > r.end {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

func (s *RangeSet) containsV6(ip uint128) bool {
	lo, hi := 0, len(s.v6)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		r := s.v6[mid]
		if cmp128(ip, r.start) < 0 {
			hi = mid
		} else if cmp128(ip, r.end) > 0 {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

func appendV4CIDRs(out []string, start, end uint32) []string {
	cur := start
	for {
		tz := 32
		if cur != 0 {
			tz = bits.TrailingZeros32(cur)
		}
		remMinus1 := end - cur
		var maxSizeExp int
		if remMinus1 == ^uint32(0) {
			maxSizeExp = 32
		} else {
			maxSizeExp = bits.Len32(remMinus1+1) - 1
		}
		k := tz
		if maxSizeExp < k {
			k = maxSizeExp
		}
		prefixLen := 32 - k
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), prefixLen).String())

		var blockLast uint32
		if k == 32 {
			blockLast = ^uint32(0)
		} else {
			blockLast = cur | ((uint32(1) << k) - 1)
		}
		if blockLast == end {
			break
		}
		cur = blockLast + 1
	}
	return out
}

func appendV6CIDRs(out []string, start, end uint128) []string {
	cur := start
	for {
		tz := tz128(cur)
		remMinus1 := sub128(end, cur)
		var maxSizeExp int
		if isMax128(remMinus1) {
			maxSizeExp = 128
		} else {
			rem := addOne128(remMinus1)
			if rem.hi != 0 {
				maxSizeExp = 64 + bits.Len64(rem.hi) - 1
			} else {
				maxSizeExp = bits.Len64(rem.lo) - 1
			}
		}
		k := tz
		if maxSizeExp < k {
			k = maxSizeExp
		}
		prefixLen := 128 - k
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], cur.hi)
		binary.BigEndian.PutUint64(b[8:], cur.lo)
		out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), prefixLen).String())

		var mask uint128
		switch {
		case k == 128:
			mask = uint128{hi: ^uint64(0), lo: ^uint64(0)}
		case k >= 64:
			mask = uint128{hi: (uint64(1) << (k - 64)) - 1, lo: ^uint64(0)}
		default:
			mask = uint128{hi: 0, lo: (uint64(1) << k) - 1}
		}
		blockLast := uint128{hi: cur.hi | mask.hi, lo: cur.lo | mask.lo}
		if blockLast == end {
			break
		}
		cur = addOne128(blockLast)
	}
	return out
}

func isV4MappedV6(b []byte) bool {
	return b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		b[8] == 0 && b[9] == 0 && b[10] == 0xff && b[11] == 0xff
}

func isNonRoutableV4(ip uint32) bool {
	switch {
	case ip>>24 == 127: // 127.0.0.0/8 loopback
		return true
	case ip>>24 == 10: // 10.0.0.0/8 private
		return true
	case ip>>20 == 0xac1: // 172.16.0.0/12 private
		return true
	case ip>>16 == 0xc0a8: // 192.168.0.0/16 private
		return true
	case ip>>16 == 0xa9fe: // 169.254.0.0/16 link-local unicast
		return true
	case ip>>8 == 0xe00000: // 224.0.0.0/24 link-local multicast
		return true
	default:
		return false
	}
}

func isNonRoutableV6(ip uint128) bool {
	switch {
	case ip.hi == 0 && ip.lo == 1: // ::1 loopback
		return true
	case ip.hi>>57 == 0x7e: // fc00::/7 private (ULA)
		return true
	case ip.hi>>54 == 0x3fa: // fe80::/10 link-local unicast
		return true
	case ip.hi>>56 == 0xff && (ip.hi>>48)&0x0f == 0x02: // ffx2::/16 link-local multicast
		return true
	default:
		return false
	}
}

func uint128FromBytes(b []byte) uint128 {
	return uint128{
		hi: binary.BigEndian.Uint64(b[:8]),
		lo: binary.BigEndian.Uint64(b[8:16]),
	}
}

func cmp128(a, b uint128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func tz128(x uint128) int {
	if x.lo != 0 {
		return bits.TrailingZeros64(x.lo)
	}
	if x.hi != 0 {
		return 64 + bits.TrailingZeros64(x.hi)
	}
	return 128
}

func sub128(a, b uint128) uint128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return uint128{hi: hi, lo: lo}
}

func addOne128(a uint128) uint128 {
	lo, carry := bits.Add64(a.lo, 1, 0)
	return uint128{hi: a.hi + carry, lo: lo}
}

func isMax128(a uint128) bool {
	return a.hi == ^uint64(0) && a.lo == ^uint64(0)
}
