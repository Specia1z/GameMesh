// Package virtualif owns the client-side layer-3 packet boundary. It does not
// install room routes or perform transport encryption; callers must provide a
// secure PacketTransport before a Bridge is started.
package virtualif

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"lanmesh/internal/domain/room"
)

const (
	DefaultMTU        = 1280
	MaxMTU            = 1280
	MaxPeers          = 253
	IPv4MinHeaderSize = 20
)

var (
	ErrInvalidConfig      = errors.New("invalid virtual interface configuration")
	ErrInvalidPacket      = errors.New("invalid overlay IPv4 packet")
	ErrWrongSource        = errors.New("overlay packet source does not match assigned IP")
	ErrWrongDest          = errors.New("overlay packet destination does not match assigned IP")
	ErrUnknownPeer        = errors.New("overlay packet peer is not authorized")
	ErrBridgeClosed       = errors.New("virtual interface bridge is closed")
	ErrTransportNotSecure = errors.New("end-to-end secure transport is not established")
)

// Config uses a /32 adapter address deliberately: merely creating an
// interface must not install an on-link room route or black-hole game traffic.
// Peer /32 routes are added later when a live authenticated path exists.
type Config struct {
	Name          string
	Address       netip.Addr
	PeerAddresses []netip.Addr
	MTU           int
}

func (c Config) Validate() error {
	pool := netip.MustParsePrefix(room.OverlayPrefix)
	if c.Name == "" || len(c.Name) > 128 || !c.Address.Is4() || !pool.Contains(c.Address) {
		return ErrInvalidConfig
	}
	localBytes := c.Address.As4()
	if localBytes[3] == 0 || localBytes[3] == 255 || len(c.PeerAddresses) > MaxPeers {
		return ErrInvalidConfig
	}
	roomPrefix := netip.PrefixFrom(c.Address, 24).Masked()
	seen := map[netip.Addr]struct{}{c.Address: {}}
	for _, peer := range c.PeerAddresses {
		if !peer.Is4() || !pool.Contains(peer) || !roomPrefix.Contains(peer) || peer.IsUnspecified() || peer.IsMulticast() || peer == c.Address {
			return ErrInvalidConfig
		}
		peerBytes := peer.As4()
		if peerBytes[3] == 0 || peerBytes[3] == 255 {
			return ErrInvalidConfig
		}
		if _, exists := seen[peer]; exists {
			return ErrInvalidConfig
		}
		seen[peer] = struct{}{}
	}
	if c.MTU == 0 {
		return nil
	}
	if c.MTU < 576 || c.MTU > MaxMTU {
		return ErrInvalidConfig
	}
	return nil
}

func (c Config) mtu() int {
	if c.MTU == 0 {
		return DefaultMTU
	}
	return c.MTU
}

// Device reads and writes raw IP packets (no Ethernet headers).
type Device interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close() error
}

// PacketTransport must provide authenticated, end-to-end encrypted delivery.
// The current relay packet protocol does not yet satisfy this interface by
// itself; callers must not pass plaintext game packets to it.
type PacketTransport interface {
	Send(context.Context, []byte) error
	Receive(context.Context) ([]byte, error)
	Close() error
}

// SecurePacketTransport is implemented only by a client transport after its
// authenticated end-to-end key handshake completes. The relay's outer HMAC
// transport does not qualify.
type SecurePacketTransport interface {
	PacketTransport
	Secure() bool
	SecurePeerAddresses() []netip.Addr
}

// PeerRouteConfigurator installs only peer /32 routes after an authenticated,
// encrypted PacketTransport has been established. It must never install a
// room-wide or default route.
type PeerRouteConfigurator interface {
	ConfigurePeerRoutes([]netip.Addr) error
	RemovePeerRoutes() error
}

type Bridge struct {
	device    Device
	transport SecurePacketTransport
	address   netip.Addr
	peers     map[netip.Addr]struct{}
	peersMu   sync.RWMutex
	mtu       int
	routeMu   sync.Mutex
	routesOn  bool
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func NewBridge(device Device, transport SecurePacketTransport, config Config) (*Bridge, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if device == nil || transport == nil {
		return nil, ErrInvalidConfig
	}
	peers := make(map[netip.Addr]struct{}, len(config.PeerAddresses))
	for _, peer := range config.PeerAddresses {
		peers[peer] = struct{}{}
	}
	return &Bridge{device: device, transport: transport, address: config.Address, peers: peers, mtu: config.mtu()}, nil
}

// ActivatePeerRoutes explicitly installs the room peers' /32 routes. Call it
// only after PacketTransport has completed authenticated end-to-end key setup.
// The adapter itself is configured with /32 and never receives a room-wide
// route or a default route.
func (b *Bridge) ActivatePeerRoutes() error {
	routeConfig, ok := b.device.(PeerRouteConfigurator)
	if !ok {
		return errors.New("virtual interface cannot configure peer routes")
	}
	b.routeMu.Lock()
	defer b.routeMu.Unlock()
	if b.closed {
		return ErrBridgeClosed
	}
	addresses := b.transport.SecurePeerAddresses()
	if len(addresses) == 0 {
		return ErrTransportNotSecure
	}
	if b.routesOn {
		return nil
	}
	if err := routeConfig.ConfigurePeerRoutes(addresses); err != nil {
		return fmt.Errorf("configure peer routes: %w", err)
	}
	b.routesOn = true
	b.peersMu.Lock()
	b.peers = mapFromAddresses(addresses)
	b.peersMu.Unlock()
	return nil
}

// DeactivatePeerRoutes removes all peer /32 routes, for example when an
// authenticated transport loses its end-to-end session or is being rotated.
func (b *Bridge) DeactivatePeerRoutes() error {
	routeConfig, ok := b.device.(PeerRouteConfigurator)
	if !ok {
		return errors.New("virtual interface cannot configure peer routes")
	}
	b.routeMu.Lock()
	defer b.routeMu.Unlock()
	if b.closed {
		return ErrBridgeClosed
	}
	if !b.routesOn {
		return nil
	}
	if err := routeConfig.RemovePeerRoutes(); err != nil {
		return err
	}
	b.routesOn = false
	b.peersMu.Lock()
	b.peers = map[netip.Addr]struct{}{}
	b.peersMu.Unlock()
	return nil
}

// UpdatePeers replaces the bridge's authorized peer set. When routes are
// active, the platform adapter atomically replaces its peer-only route list.
func (b *Bridge) UpdatePeers(peers []netip.Addr) error {
	config := Config{Name: "Lanmesh", Address: b.address, PeerAddresses: append([]netip.Addr(nil), peers...), MTU: b.mtu}
	if err := config.Validate(); err != nil {
		return err
	}
	b.routeMu.Lock()
	defer b.routeMu.Unlock()
	if b.closed {
		return ErrBridgeClosed
	}
	authorized := mapFromAddresses(b.transport.SecurePeerAddresses())
	for _, peer := range peers {
		if _, ok := authorized[peer]; !ok {
			return ErrUnknownPeer
		}
	}
	if b.routesOn && len(peers) > 0 && !b.transport.Secure() {
		return ErrTransportNotSecure
	}
	if routeConfig, ok := b.device.(PeerRouteConfigurator); ok {
		if len(peers) == 0 {
			if err := routeConfig.RemovePeerRoutes(); err != nil {
				return err
			}
			b.routesOn = false
		} else if b.routesOn {
			if err := routeConfig.ConfigurePeerRoutes(peers); err != nil {
				return err
			}
		} else if b.transport.Secure() {
			if err := routeConfig.ConfigurePeerRoutes(peers); err != nil {
				return err
			}
			b.routesOn = true
		}
	}
	newPeers := mapFromAddresses(peers)
	b.peersMu.Lock()
	b.peers = newPeers
	b.peersMu.Unlock()
	return nil
}

func mapFromAddresses(addresses []netip.Addr) map[netip.Addr]struct{} {
	result := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		result[address] = struct{}{}
	}
	return result
}

// ValidateOutbound validates an IPv4 packet read from the interface before it
// is handed to an authenticated transport.
func (b *Bridge) ValidateOutbound(packet []byte) error {
	source, destination, err := validateIPv4Packet(packet, b.mtu)
	if err != nil {
		return err
	}
	if source != b.address {
		return ErrWrongSource
	}
	b.peersMu.RLock()
	_, ok := b.peers[destination]
	b.peersMu.RUnlock()
	if !ok {
		return ErrUnknownPeer
	}
	return nil
}

// ValidateInbound validates an authenticated/decrypted transport packet before
// it is written into the interface.
func (b *Bridge) ValidateInbound(packet []byte) error {
	source, destination, err := validateIPv4Packet(packet, b.mtu)
	if err != nil {
		return err
	}
	if destination != b.address {
		return ErrWrongDest
	}
	b.peersMu.RLock()
	_, ok := b.peers[source]
	b.peersMu.RUnlock()
	if !ok {
		return ErrUnknownPeer
	}
	return nil
}

// Run pumps packets in both directions. Closing the bridge cancels a blocked
// device/transport operation; both adapters are owned by the bridge.
func (b *Bridge) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	defer b.Close()
	if _, routeCapable := b.device.(PeerRouteConfigurator); routeCapable {
		b.routeMu.Lock()
		b.peersMu.RLock()
		hasPeers := len(b.peers) > 0
		b.peersMu.RUnlock()
		ready := b.routesOn || !hasPeers
		b.routeMu.Unlock()
		if !ready {
			return errors.New("peer routes are inactive; establish secure transport and activate routes first")
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		_ = b.Close()
	}()

	errs := make(chan error, 2)
	go func() {
		for {
			packet, err := b.device.ReadPacket()
			if err != nil {
				errs <- err
				return
			}
			if err = b.ValidateOutbound(packet); err != nil {
				continue
			}
			if err = b.transport.Send(runCtx, packet); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		for {
			packet, err := b.transport.Receive(runCtx)
			if err != nil {
				errs <- err
				return
			}
			if err = b.ValidateInbound(packet); err != nil {
				continue
			}
			if err = b.device.WritePacket(packet); err != nil {
				errs <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func (b *Bridge) Close() error {
	b.closeOnce.Do(func() {
		b.routeMu.Lock()
		b.closed = true
		var routeErr error
		if routeConfig, ok := b.device.(PeerRouteConfigurator); ok {
			routeErr = routeConfig.RemovePeerRoutes()
		}
		b.routesOn = false
		b.routeMu.Unlock()
		deviceErr := b.device.Close()
		transportErr := b.transport.Close()
		b.closeErr = errors.Join(routeErr, deviceErr, transportErr)
	})
	return b.closeErr
}

func validateIPv4Packet(packet []byte, mtu int) (netip.Addr, netip.Addr, error) {
	if len(packet) < IPv4MinHeaderSize || len(packet) > mtu || packet[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, ErrInvalidPacket
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < IPv4MinHeaderSize || headerLen > len(packet) {
		return netip.Addr{}, netip.Addr{}, ErrInvalidPacket
	}
	totalLen := int(packet[2])<<8 | int(packet[3])
	if totalLen != len(packet) || totalLen < headerLen || !validIPv4HeaderChecksum(packet[:headerLen]) {
		return netip.Addr{}, netip.Addr{}, ErrInvalidPacket
	}
	var source, destination [4]byte
	copy(source[:], packet[12:16])
	copy(destination[:], packet[16:20])
	destinationAddr := netip.AddrFrom4(destination)
	if destinationAddr.IsUnspecified() || destinationAddr.IsMulticast() || destinationAddr == netip.MustParseAddr("255.255.255.255") {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: non-unicast destination", ErrInvalidPacket)
	}
	return netip.AddrFrom4(source), netip.AddrFrom4(destination), nil
}

func validIPv4HeaderChecksum(header []byte) bool {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(header[i])<<8 | uint32(header[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return sum == 0xffff
}
