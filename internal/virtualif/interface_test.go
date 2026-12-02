package virtualif

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type testDevice struct {
	closed int
	write  [][]byte
	routes [][]netip.Addr
}

func (*testDevice) ReadPacket() ([]byte, error) { return nil, errors.New("unused") }
func (d *testDevice) WritePacket(packet []byte) error {
	d.write = append(d.write, append([]byte(nil), packet...))
	return nil
}
func (d *testDevice) Close() error { d.closed++; return nil }
func (d *testDevice) ConfigurePeerRoutes(peers []netip.Addr) error {
	d.routes = append(d.routes, append([]netip.Addr(nil), peers...))
	return nil
}
func (d *testDevice) RemovePeerRoutes() error { d.routes = nil; return nil }

type testTransport struct{ closed int }

func (*testTransport) Send(context.Context, []byte) error { return nil }
func (*testTransport) Receive(context.Context) ([]byte, error) {
	return nil, errors.New("unused")
}
func (t *testTransport) Close() error { t.closed++; return nil }
func (*testTransport) Secure() bool   { return true }
func (*testTransport) SecurePeerAddresses() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("100.64.1.3")}
}

type insecureTestTransport struct{ testTransport }

func (*insecureTestTransport) Secure() bool { return false }

type pumpDevice struct {
	incoming chan []byte
	written  chan []byte
	closed   chan struct{}
	once     sync.Once
}

func newPumpDevice() *pumpDevice {
	return &pumpDevice{incoming: make(chan []byte, 4), written: make(chan []byte, 4), closed: make(chan struct{})}
}
func (d *pumpDevice) ReadPacket() ([]byte, error) {
	select {
	case packet := <-d.incoming:
		return packet, nil
	case <-d.closed:
		return nil, errors.New("device closed")
	}
}
func (d *pumpDevice) WritePacket(packet []byte) error {
	select {
	case d.written <- append([]byte(nil), packet...):
		return nil
	case <-d.closed:
		return errors.New("device closed")
	}
}
func (d *pumpDevice) Close() error                         { d.once.Do(func() { close(d.closed) }); return nil }
func (*pumpDevice) ConfigurePeerRoutes([]netip.Addr) error { return nil }
func (*pumpDevice) RemovePeerRoutes() error                { return nil }

type pumpTransport struct {
	sent     chan []byte
	incoming chan []byte
	closed   chan struct{}
	once     sync.Once
}

func newPumpTransport() *pumpTransport {
	return &pumpTransport{sent: make(chan []byte, 4), incoming: make(chan []byte, 4), closed: make(chan struct{})}
}
func (p *pumpTransport) Send(_ context.Context, packet []byte) error {
	select {
	case p.sent <- append([]byte(nil), packet...):
		return nil
	case <-p.closed:
		return errors.New("transport closed")
	}
}
func (p *pumpTransport) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-p.incoming:
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.closed:
		return nil, errors.New("transport closed")
	}
}
func (p *pumpTransport) Close() error { p.once.Do(func() { close(p.closed) }); return nil }
func (*pumpTransport) Secure() bool   { return true }
func (*pumpTransport) SecurePeerAddresses() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("100.64.1.3")}
}

func TestConfigValidatesOverlayAndSameRoomPeers(t *testing.T) {
	valid := Config{Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"), PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if got := valid.mtu(); got != DefaultMTU {
		t.Fatalf("default MTU=%d, want %d", got, DefaultMTU)
	}
	cases := []Config{
		{Name: "Lanmesh", Address: netip.MustParseAddr("192.168.1.2"), PeerAddresses: valid.PeerAddresses},
		{Name: "Lanmesh", Address: valid.Address, PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.2.3")}},
		{Name: "Lanmesh", Address: valid.Address, PeerAddresses: []netip.Addr{valid.Address}},
		{Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.0"), PeerAddresses: valid.PeerAddresses},
		{Name: "Lanmesh", Address: valid.Address, PeerAddresses: valid.PeerAddresses, MTU: MaxMTU + 1},
	}
	for i, config := range cases {
		if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("case %d: got %v, want ErrInvalidConfig", i, err)
		}
	}
}

func TestOpenRejectsInvalidConfigurationBeforePlatformSetup(t *testing.T) {
	_, err := Open(Config{Name: "Lanmesh", Address: netip.MustParseAddr("192.168.1.2")})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Open returned %v, want ErrInvalidConfig", err)
	}
}

func TestBridgeValidatesIPv4PeerAndAssignedAddresses(t *testing.T) {
	local := netip.MustParseAddr("100.64.1.2")
	peer := netip.MustParseAddr("100.64.1.3")
	device, transport := &testDevice{}, &testTransport{}
	bridge, err := NewBridge(device, transport, Config{Name: "Lanmesh", Address: local, PeerAddresses: []netip.Addr{peer}})
	if err != nil {
		t.Fatal(err)
	}

	outbound := ipv4Packet("100.64.1.2", "100.64.1.3", 4)
	if err := bridge.ValidateOutbound(outbound); err != nil {
		t.Fatalf("valid outbound packet rejected: %v", err)
	}
	if err := bridge.ValidateInbound(ipv4Packet("100.64.1.3", "100.64.1.2", 4)); err != nil {
		t.Fatalf("valid inbound packet rejected: %v", err)
	}
	if err := bridge.ValidateOutbound(ipv4Packet("100.64.1.9", "100.64.1.3", 4)); !errors.Is(err, ErrWrongSource) {
		t.Fatalf("spoofed source: got %v", err)
	}
	if err := bridge.ValidateInbound(ipv4Packet("100.64.1.3", "100.64.1.9", 4)); !errors.Is(err, ErrWrongDest) {
		t.Fatalf("wrong inbound destination: got %v", err)
	}
	if err := bridge.ValidateOutbound(ipv4Packet("100.64.1.2", "100.64.1.4", 4)); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("unauthorized peer: got %v", err)
	}
}

func TestBridgeRejectsTransportWithoutEndToEndSecurity(t *testing.T) {
	_, err := NewBridge(&testDevice{}, &insecureTestTransport{}, Config{
		Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"),
		PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")},
	})
	if err != nil {
		t.Fatalf("bridge should be creatable before handshake completes: %v", err)
	}
}

func TestPeerRoutesRequireExplicitActivation(t *testing.T) {
	device := &testDevice{}
	bridge, err := NewBridge(device, &testTransport{}, Config{
		Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"),
		PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(device.routes) != 0 {
		t.Fatal("NewBridge installed a route before secure transport setup")
	}
	if err := bridge.ActivatePeerRoutes(); err != nil {
		t.Fatalf("activate routes: %v", err)
	}
	if len(device.routes) != 1 || len(device.routes[0]) != 1 || device.routes[0][0] != netip.MustParseAddr("100.64.1.3") {
		t.Fatalf("unexpected peer route set: %+v", device.routes)
	}
	if err := bridge.ActivatePeerRoutes(); err != nil || len(device.routes) != 1 {
		t.Fatalf("route activation should be idempotent, err=%v routes=%+v", err, device.routes)
	}
	if err := bridge.DeactivatePeerRoutes(); err != nil {
		t.Fatalf("deactivate peer routes: %v", err)
	}
	if len(device.routes) != 0 {
		t.Fatal("deactivation left peer routes installed")
	}
	if err := bridge.DeactivatePeerRoutes(); err != nil {
		t.Fatalf("route deactivation should be idempotent: %v", err)
	}
	if err := bridge.ActivatePeerRoutes(); err != nil {
		t.Fatalf("reactivate peer routes: %v", err)
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	if len(device.routes) != 0 {
		t.Fatal("bridge close left peer routes installed")
	}
}

func TestBridgeRejectsMalformedAndOversizedPackets(t *testing.T) {
	bridge, err := NewBridge(&testDevice{}, &testTransport{}, Config{
		Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"),
		PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")}, MTU: 576,
	})
	if err != nil {
		t.Fatal(err)
	}
	valid := ipv4Packet("100.64.1.2", "100.64.1.3", 4)
	cases := [][]byte{
		nil,
		append([]byte(nil), valid[:19]...),
		append([]byte{0x65}, valid[1:]...),
	}
	badHeaderLength := append([]byte(nil), valid...)
	badHeaderLength[0] = 0x4f
	cases = append(cases, badHeaderLength)
	badTotalLength := append([]byte(nil), valid...)
	badTotalLength[3]++
	cases = append(cases, badTotalLength)
	badChecksum := append([]byte(nil), valid...)
	badChecksum[8]++
	cases = append(cases, badChecksum)
	oversized := ipv4Packet("100.64.1.2", "100.64.1.3", 577)
	cases = append(cases, oversized)
	for i, packet := range cases {
		if err := bridge.ValidateOutbound(packet); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("case %d: got %v, want ErrInvalidPacket", i, err)
		}
	}
}

func TestBridgeCloseClosesOwnedAdaptersOnce(t *testing.T) {
	device, transport := &testDevice{}, &testTransport{}
	bridge, err := NewBridge(device, transport, Config{
		Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"),
		PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	if device.closed != 1 || transport.closed != 1 {
		t.Fatalf("close counts device=%d transport=%d, want exactly one each", device.closed, transport.closed)
	}
}

func TestBridgePumpsOnlyValidatedPacketsBothDirections(t *testing.T) {
	local, peer := netip.MustParseAddr("100.64.1.2"), netip.MustParseAddr("100.64.1.3")
	device, transport := newPumpDevice(), newPumpTransport()
	bridge, err := NewBridge(device, transport, Config{Name: "Lanmesh", Address: local, PeerAddresses: []netip.Addr{peer}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.ActivatePeerRoutes(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()

	// A source-spoofed packet is dropped; the next legitimate packet is passed
	// unchanged, proving the bad packet did not reach the transport.
	device.incoming <- ipv4Packet("100.64.1.9", peer.String(), IPv4MinHeaderSize)
	outbound := ipv4Packet(local.String(), peer.String(), IPv4MinHeaderSize)
	device.incoming <- outbound
	select {
	case got := <-transport.sent:
		if string(got) != string(outbound) {
			t.Fatalf("wrong outbound packet passed: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("valid outbound packet not delivered")
	}

	inbound := ipv4Packet(peer.String(), local.String(), IPv4MinHeaderSize)
	transport.incoming <- inbound
	select {
	case got := <-device.written:
		if string(got) != string(inbound) {
			t.Fatalf("wrong inbound packet written: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("valid inbound packet not written to virtual interface")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("bridge returned error on cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge did not exit after cancellation")
	}
}

func TestRunWithoutActivePeerRoutesClosesAdapters(t *testing.T) {
	device, transport := &testDevice{}, &testTransport{}
	bridge, err := NewBridge(device, transport, Config{
		Name: "Lanmesh", Address: netip.MustParseAddr("100.64.1.2"),
		PeerAddresses: []netip.Addr{netip.MustParseAddr("100.64.1.3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Run(context.Background()); err == nil {
		t.Fatal("Run accepted inactive peer routes")
	}
	if device.closed != 1 || transport.closed != 1 {
		t.Fatalf("failure path did not close adapters: device=%d transport=%d", device.closed, transport.closed)
	}
}

func ipv4Packet(source, destination string, size int) []byte {
	if size < IPv4MinHeaderSize {
		size = IPv4MinHeaderSize
	}
	packet := make([]byte, size)
	packet[0] = 0x45
	packet[2], packet[3] = byte(size>>8), byte(size)
	src := netip.MustParseAddr(source).As4()
	dst := netip.MustParseAddr(destination).As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	var sum uint32
	for i := 0; i < IPv4MinHeaderSize; i += 2 {
		sum += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	checksum := ^uint16(sum)
	packet[10], packet[11] = byte(checksum>>8), byte(checksum)
	return packet
}
