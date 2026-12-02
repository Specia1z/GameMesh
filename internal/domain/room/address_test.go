package room

import (
	"errors"
	"net/netip"
	"testing"
)

func TestSubnetForOrdinalBoundaries(t *testing.T) {
	cases := []struct {
		ordinal uint32
		want    string
	}{
		{0, "100.64.0.0/24"},
		{1, "100.64.1.0/24"},
		{255, "100.64.255.0/24"},
		{256, "100.65.0.0/24"},
		{MaxRoomNetworks - 1, "100.127.255.0/24"},
	}
	seen := make(map[netip.Prefix]bool)
	for _, tc := range cases {
		got, err := SubnetForOrdinal(tc.ordinal)
		if err != nil {
			t.Fatalf("ordinal %d: %v", tc.ordinal, err)
		}
		if got.String() != tc.want {
			t.Errorf("ordinal %d: got %s, want %s", tc.ordinal, got, tc.want)
		}
		if seen[got] {
			t.Errorf("duplicate allocation: %s", got)
		}
		seen[got] = true
	}
	if _, err := SubnetForOrdinal(MaxRoomNetworks); !errors.Is(err, ErrAddressPoolExhausted) {
		t.Fatalf("expected exhausted error, got %v", err)
	}
}

func TestHostAddressValidatesPrefixAndReservedIDs(t *testing.T) {
	p := netip.MustParsePrefix("100.64.7.0/24")
	got, err := HostAddress(p, 1)
	if err != nil || got.String() != "100.64.7.1" {
		t.Fatalf("host address: %s %v", got, err)
	}
	if _, err := HostAddress(p, 0); err == nil {
		t.Fatal("network ID must not be assignable")
	}
	if _, err := HostAddress(p, 255); err == nil {
		t.Fatal("broadcast ID must not be assignable")
	}
	if _, err := HostAddress(netip.MustParsePrefix("192.168.1.0/24"), 2); !errors.Is(err, ErrInvalidRoomPrefix) {
		t.Fatalf("expected out-of-pool prefix error, got %v", err)
	}
}

func TestParseNetworkAndHostIDEnforceSubnetMembership(t *testing.T) {
	p, err := ParseNetwork("100.64.9.123/24")
	if err != nil || NetworkString(p) != "100.64.9.0/24" {
		t.Fatalf("canonical prefix: %v %v", p, err)
	}
	id, err := HostIDFromAddress(p, "100.64.9.23")
	if err != nil || id != 23 {
		t.Fatalf("host ID: %d %v", id, err)
	}
	if _, err := HostIDFromAddress(p, "100.64.10.23"); !errors.Is(err, ErrInvalidRoomPrefix) {
		t.Fatalf("foreign subnet must be rejected, got %v", err)
	}
	if _, err := ParseNetwork("10.1.2.0/24"); !errors.Is(err, ErrInvalidRoomPrefix) {
		t.Fatalf("out-of-pool network must be rejected, got %v", err)
	}
}

func TestNextMemberHostAvoidsHostAndExistingMembers(t *testing.T) {
	got, err := NextMemberHost([]uint8{1, 2, 3, 9})
	if err != nil || got != 4 {
		t.Fatalf("got %d, err %v", got, err)
	}
	used := make([]uint8, 254)
	for i := range used {
		used[i] = uint8(i + 1)
	}
	if _, err := NextMemberHost(used); !errors.Is(err, ErrHostPoolExhausted) {
		t.Fatalf("expected host pool exhausted, got %v", err)
	}
}
