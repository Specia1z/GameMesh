package virtualif

import (
	"errors"
	"net/netip"
)

// Open creates a native layer-3 adapter and assigns the provided address as
// /32. No room or default route is installed.
func Open(config Config) (Device, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return openNative(config)
}

var ErrNativeUnavailable = errors.New("native virtual interface is unavailable on this platform")

func hostAddress(address netip.Addr) netip.Prefix { return netip.PrefixFrom(address, 32) }
