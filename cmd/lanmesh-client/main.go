package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"lanmesh/internal/client/enrollmentclient"
	"lanmesh/internal/client/identitykey"
	"lanmesh/internal/client/relaytransport"
	"lanmesh/internal/virtualif"
)

type options struct {
	apiBase, relayBase, relayUDP, token, deviceID, roomID, identityPath, name string
	mtu                                                                       int
}

func main() {
	var opts options
	flag.StringVar(&opts.apiBase, "api", "", "control-plane HTTPS base URL")
	flag.StringVar(&opts.relayBase, "relay", "", "relay enrollment HTTPS base URL")
	flag.StringVar(&opts.relayUDP, "relay-udp", "", "relay UDP endpoint host:port")
	flag.StringVar(&opts.token, "token", "", "control-plane bearer token")
	flag.StringVar(&opts.deviceID, "device", "", "registered device ID")
	flag.StringVar(&opts.roomID, "room", "", "joined room ID")
	flag.StringVar(&opts.identityPath, "identity-key", "", "encrypted identity key path")
	flag.StringVar(&opts.name, "interface", "Lanmesh", "virtual interface name")
	flag.IntVar(&opts.mtu, "mtu", virtualif.DefaultMTU, "virtual interface MTU")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts); err != nil {
		slog.Error("lanmesh client stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opts options) error {
	if opts.apiBase == "" || opts.relayBase == "" || opts.relayUDP == "" || opts.token == "" || opts.deviceID == "" || opts.roomID == "" {
		return errors.New("--api, --relay, --relay-udp, --token, --device and --room are required")
	}
	if opts.identityPath == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		opts.identityPath = filepath.Join(base, "lanmesh", "device-identity.key")
	}
	identity, err := identitykey.LoadOrCreate(opts.identityPath)
	if err != nil {
		return fmt.Errorf("load identity key: %w", err)
	}
	defer zero(identity)
	client, err := enrollmentclient.New(enrollmentclient.Config{APIBase: opts.apiBase, RelayBase: opts.relayBase, APIToken: opts.token, DeviceID: opts.deviceID, RoomID: opts.roomID, PrivateKey: identity})
	if err != nil {
		return err
	}
	session, err := client.Enroll(ctx)
	if err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	defer zero(session.PacketKey)
	defer closeSession(client, session)
	if !session.ExpiresAt.After(time.Now()) {
		return errors.New("relay enrollment session is already expired")
	}
	sessionCtx, sessionCancel := context.WithDeadline(ctx, session.ExpiresAt)
	defer sessionCancel()
	if !session.Address.Is4() || session.Address.Is4In6() {
		return errors.New("relay returned invalid IPv4 overlay address")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", opts.relayUDP)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	device, err := virtualif.Open(virtualif.Config{Name: opts.name, Address: session.Address, MTU: opts.mtu})
	if err != nil {
		return fmt.Errorf("create Wintun interface: %w", err)
	}
	defer func() {
		if err := device.Close(); err != nil {
			slog.Error("virtual interface cleanup failed", "error", err)
		}
	}()
	roster, err := client.Peers(ctx, session)
	if err != nil {
		return fmt.Errorf("read initial peer roster: %w", err)
	}
	transport, err := relaytransport.New(relaytransport.Config{SessionID: session.SessionID, Address: session.Address, PacketKey: session.PacketKey, IdentityKey: identity, Peers: roster, Conn: conn})
	if err != nil {
		return err
	}
	if err = transport.Start(sessionCtx); err != nil {
		_ = transport.Close()
		return err
	}
	defer transport.Close()
	bridge, err := virtualif.NewBridge(device, transport, virtualif.Config{Name: opts.name, Address: session.Address, MTU: opts.mtu})
	if err != nil {
		return err
	}
	if err = waitForSecurePeer(sessionCtx, client, session, transport, bridge); err != nil {
		_ = bridge.Close()
		return err
	}
	go pollRoster(sessionCtx, client, session, transport, bridge)
	fmt.Printf("Lanmesh relay transport established for room %s as %s; per-peer encrypted packets active.\n", session.RoomID, session.Address)
	return bridge.Run(sessionCtx)
}

func waitForSecurePeer(ctx context.Context, client *enrollmentclient.Client, session enrollmentclient.Enrollment, transport *relaytransport.Transport, bridge *virtualif.Bridge) error {
	ticker := time.NewTicker(700 * time.Millisecond)
	defer ticker.Stop()
	for {
		secure := transport.SecurePeerAddresses()
		if len(secure) > 0 {
			if err := bridge.UpdatePeers(secure); err != nil {
				return err
			}
			return bridge.ActivatePeerRoutes()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			roster, err := client.Peers(ctx, session)
			if err != nil {
				continue
			}
			if err = transport.UpdatePeers(roster); err != nil {
				return err
			}
		}
	}
}

func pollRoster(ctx context.Context, client *enrollmentclient.Client, session enrollmentclient.Enrollment, transport *relaytransport.Transport, bridge *virtualif.Bridge) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := ipSet(transport.SecurePeerAddresses())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			roster, err := client.Peers(ctx, session)
			if err != nil {
				continue
			}
			if err = transport.UpdatePeers(roster); err != nil {
				slog.Warn("peer roster update failed", "error", err)
				continue
			}
			addresses := transport.SecurePeerAddresses()
			if sameIPs(last, addresses) {
				continue
			}
			if err = bridge.UpdatePeers(addresses); err != nil {
				slog.Warn("peer route update failed", "error", err)
				continue
			}
			last = ipSet(addresses)
		}
	}
}

func peerIPs(peers []relaytransport.Peer) []netip.Addr {
	out := make([]netip.Addr, 0, len(peers))
	for _, peer := range peers {
		out = append(out, peer.Address)
	}
	return out
}
func ipSet(addresses []netip.Addr) map[string]struct{} {
	out := map[string]struct{}{}
	for _, address := range addresses {
		out[address.String()] = struct{}{}
	}
	return out
}
func sameIPs(previous map[string]struct{}, current []netip.Addr) bool {
	if previous == nil || len(previous) != len(current) {
		return false
	}
	for _, address := range current {
		if _, ok := previous[address.String()]; !ok {
			return false
		}
	}
	return true
}
func closeSession(client *enrollmentclient.Client, session enrollmentclient.Enrollment) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.CloseSession(ctx, session); err != nil {
		slog.Warn("close relay enrollment session", "error", err)
	}
}
func zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
