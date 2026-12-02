// Package room contains room-specific allocation rules. It has no dependencies
// on HTTP, storage drivers, or operating-system networking interfaces.
package room

import (
	"errors"
	"fmt"
	"net/netip"
)

const (
	// OverlayPrefix is the RFC 6598 shared address space reserved for carrier-grade NAT.
	OverlayPrefix   = "100.64.0.0/10"
	RoomPrefixBits  = 24
	MaxRoomNetworks = 1 << (RoomPrefixBits - 10)
)

var (
	ErrAddressPoolExhausted = errors.New("room address pool exhausted")
	ErrInvalidRoomPrefix    = errors.New("invalid room IPv4 /24 prefix")
	ErrHostPoolExhausted    = errors.New("room host address pool exhausted")
)

// SubnetForOrdinal deterministically maps a persisted zero-based sequence ordinal
// to one isolated /24 within 100.64.0.0/10. Ordinals are never wrapped/reused.
func SubnetForOrdinal(ordinal uint32) (netip.Prefix, error) {
	if ordinal >= MaxRoomNetworks {
		return netip.Prefix{}, ErrAddressPoolExhausted
	}
	base := uint32(100)<<24 | uint32(64)<<16
	ipNum := base + (ordinal << 8)
	ip := netip.AddrFrom4([4]byte{byte(ipNum >> 24), byte(ipNum >> 16), byte(ipNum >> 8), byte(ipNum)})
	return netip.PrefixFrom(ip, RoomPrefixBits), nil
}

// HostAddress returns the address for hostID in a room /24. Network (.0) and
// broadcast (.255) remain reserved; callers persist hostID under a uniqueness constraint.
func HostAddress(prefix netip.Prefix, hostID uint8) (netip.Addr, error) {
	prefix = prefix.Masked()
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() != RoomPrefixBits || !netip.MustParsePrefix(OverlayPrefix).Contains(prefix.Addr()) {
		return netip.Addr{}, ErrInvalidRoomPrefix
	}
	if hostID == 0 || hostID == 255 {
		return netip.Addr{}, fmt.Errorf("room host id %d is reserved", hostID)
	}
	base := prefix.Addr().As4()
	base[3] = hostID
	return netip.AddrFrom4(base), nil
}

// ParseNetwork validates a persisted room network prefix and returns its masked
// canonical representation. Storage adapters should delegate parsing here.
func ParseNetwork(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, ErrInvalidRoomPrefix
	}
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() || prefix.Bits() != RoomPrefixBits || !netip.MustParsePrefix(OverlayPrefix).Contains(prefix.Addr()) {
		return netip.Prefix{}, ErrInvalidRoomPrefix
	}
	return prefix, nil
}

// HostIDFromAddress validates a stored room membership address against its room
// subnet and extracts the host octet for deterministic member allocation.
func HostIDFromAddress(prefix netip.Prefix, value string) (uint8, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() || !prefix.Contains(addr) {
		return 0, ErrInvalidRoomPrefix
	}
	return addr.As4()[3], nil
}

// NextMemberHost selects the first free member host address. Host ID 1 is
// reserved for the room creator; member addresses begin at 2.
func NextMemberHost(used []uint8) (uint8, error) {
	var occupied [256]bool
	for _, host := range used {
		occupied[host] = true
	}
	for host := uint16(2); host <= 254; host++ {
		if !occupied[host] {
			return uint8(host), nil
		}
	}
	return 0, ErrHostPoolExhausted
}

func NetworkString(prefix netip.Prefix) string { return prefix.Masked().String() }
