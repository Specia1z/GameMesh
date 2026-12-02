//go:build windows

package virtualif

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func openNative(config Config) (Device, error) {
	d, err := tun.CreateTUN(config.Name, config.mtu())
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter: %w", err)
	}
	withLUID, ok := d.(interface{ LUID() uint64 })
	if !ok {
		_ = d.Close()
		return nil, fmt.Errorf("created tunnel does not expose Windows interface LUID")
	}
	luid := winipcfg.LUID(withLUID.LUID())
	ipInterface, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("read Wintun IPv4 interface settings: %w", err)
	}
	previousMTU := ipInterface.NLMTU
	ipInterface.NLMTU = uint32(config.mtu())
	if err = ipInterface.Set(); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("set Wintun IPv4 MTU: %w", err)
	}
	if err = luid.AddIPAddress(hostAddress(config.Address)); err != nil {
		ipInterface.NLMTU = previousMTU
		_ = ipInterface.Set()
		_ = d.Close()
		return nil, fmt.Errorf("assign Wintun IPv4 address: %w", err)
	}
	return &nativeDevice{device: d, address: hostAddress(config.Address), luid: luid, previousMTU: previousMTU}, nil
}

type nativeDevice struct {
	device      tun.Device
	address     netip.Prefix
	luid        winipcfg.LUID
	previousMTU uint32
	peerRoutes  []netip.Prefix
	closeOnce   sync.Once
	closeErr    error
}

func (d *nativeDevice) ConfigurePeerRoutes(peers []netip.Addr) error {
	if len(peers) > MaxPeers {
		return ErrInvalidConfig
	}
	localRoom := d.address.Masked()
	seen := make(map[netip.Addr]struct{}, len(peers))
	for _, peer := range peers {
		if !peer.Is4() || !localRoom.Contains(peer) || peer == d.address.Addr() {
			return ErrInvalidConfig
		}
		octets := peer.As4()
		if octets[3] == 0 || octets[3] == 255 {
			return ErrInvalidConfig
		}
		if _, exists := seen[peer]; exists {
			return ErrInvalidConfig
		}
		seen[peer] = struct{}{}
	}
	oldRoutes := append([]netip.Prefix(nil), d.peerRoutes...)
	wanted := make([]netip.Prefix, 0, len(peers))
	for _, peer := range peers {
		wanted = append(wanted, netip.PrefixFrom(peer, 32))
	}
	has := func(routes []netip.Prefix, target netip.Prefix) bool {
		for _, route := range routes {
			if route == target {
				return true
			}
		}
		return false
	}
	var added []netip.Prefix
	for _, route := range wanted {
		if has(oldRoutes, route) {
			continue
		}
		if err := d.luid.AddRoute(route, netip.IPv4Unspecified(), 1); err != nil {
			var cleanupErrors []error
			remaining := append([]netip.Prefix(nil), oldRoutes...)
			for _, newRoute := range added {
				if cleanupErr := d.luid.DeleteRoute(newRoute, netip.IPv4Unspecified()); cleanupErr != nil && !errors.Is(cleanupErr, windows.ERROR_NOT_FOUND) {
					cleanupErrors = append(cleanupErrors, cleanupErr)
					remaining = append(remaining, newRoute)
				}
			}
			d.peerRoutes = remaining
			return errors.Join(err, errors.Join(cleanupErrors...))
		}
		added = append(added, route)
	}
	remainingOld := make([]netip.Prefix, 0, len(oldRoutes))
	for _, old := range oldRoutes {
		if has(wanted, old) {
			remainingOld = append(remainingOld, old)
			continue
		}
		if err := d.luid.DeleteRoute(old, netip.IPv4Unspecified()); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			var cleanupErrors []error
			remaining := append([]netip.Prefix(nil), remainingOld...)
			remaining = append(remaining, old)
			for _, newRoute := range added {
				if cleanupErr := d.luid.DeleteRoute(newRoute, netip.IPv4Unspecified()); cleanupErr != nil && !errors.Is(cleanupErr, windows.ERROR_NOT_FOUND) {
					cleanupErrors = append(cleanupErrors, cleanupErr)
					remaining = append(remaining, newRoute)
				}
			}
			d.peerRoutes = remaining
			return errors.Join(err, errors.Join(cleanupErrors...))
		}
	}
	d.peerRoutes = wanted
	return nil
}

func (d *nativeDevice) RemovePeerRoutes() error {
	var errs []error
	remaining := make([]netip.Prefix, 0, len(d.peerRoutes))
	for _, route := range d.peerRoutes {
		if err := d.luid.DeleteRoute(route, netip.IPv4Unspecified()); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			errs = append(errs, err)
			remaining = append(remaining, route)
		}
	}
	d.peerRoutes = remaining
	return errors.Join(errs...)
}

func (d *nativeDevice) ReadPacket() ([]byte, error) {
	mtu, err := d.device.MTU()
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, mtu+1)
	sizes := []int{0}
	n, err := d.device.Read([][]byte{buffer}, sizes, 0)
	if err != nil {
		return nil, err
	}
	if n != 1 || sizes[0] <= 0 || sizes[0] > mtu {
		return nil, ErrInvalidPacket
	}
	return buffer[:sizes[0]], nil
}

func (d *nativeDevice) WritePacket(packet []byte) error {
	n, err := d.device.Write([][]byte{packet}, 0)
	if err != nil {
		return err
	}
	if n != 1 {
		return io.ErrShortWrite
	}
	return nil
}

func (d *nativeDevice) Close() error {
	d.closeOnce.Do(func() {
		if err := d.RemovePeerRoutes(); err != nil && d.closeErr == nil {
			d.closeErr = err
		}
		if d.luid != 0 {
			if err := d.luid.DeleteIPAddress(d.address); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && d.closeErr == nil {
				d.closeErr = err
			}
			if ipInterface, err := d.luid.IPInterface(windows.AF_INET); err != nil {
				if d.closeErr == nil {
					d.closeErr = err
				}
			} else {
				ipInterface.NLMTU = d.previousMTU
				if err = ipInterface.Set(); err != nil && d.closeErr == nil {
					d.closeErr = err
				}
			}
		}
		if err := d.device.Close(); err != nil && d.closeErr == nil {
			d.closeErr = err
		}
	})
	return d.closeErr
}
