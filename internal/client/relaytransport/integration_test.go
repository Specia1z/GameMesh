package relaytransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/packetagent"
	"lanmesh/internal/relay/sessionhub"
)

type integrationValidator struct{ sessions []enrollment.Session }

func (v *integrationValidator) Validate(context.Context, string) (enrollment.Session, error) {
	return enrollment.Session{}, errors.New("unused")
}
func (v *integrationValidator) ActiveSessions(context.Context) ([]enrollment.Session, error) {
	out := append([]enrollment.Session(nil), v.sessions...)
	for i := range out {
		out[i].PacketKey = append([]byte(nil), v.sessions[i].PacketKey...)
	}
	return out, nil
}

func TestTwoClientsExchangeEncryptedIPv4ThroughRelay(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	keyA := bytes.Repeat([]byte{0x31}, 32)
	keyB := bytes.Repeat([]byte{0x72}, 32)
	expires := time.Now().Add(5 * time.Minute)
	aSession := enrollment.Session{ID: "00112233445566778899aabbccddeeff", UserID: "a", DeviceID: "da", RoomID: "room", ClientIP: netip.MustParseAddr("100.64.8.2"), PacketKey: keyA, ExpiresAt: expires}
	bSession := enrollment.Session{ID: "ffeeddccbbaa99887766554433221100", UserID: "b", DeviceID: "db", RoomID: "room", ClientIP: netip.MustParseAddr("100.64.8.3"), PacketKey: keyB, ExpiresAt: expires}
	hub := sessionhub.New()
	if err = hub.Register(aSession); err != nil {
		t.Fatal(err)
	}
	if err = hub.Register(bSession); err != nil {
		t.Fatal(err)
	}
	agent, err := packetagent.New(server, &integrationValidator{sessions: []enrollment.Session{aSession, bSession}}, hub)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agentDone := make(chan error, 1)
	go func() { agentDone <- agent.Run(ctx, server) }()

	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	connA, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	connB, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	transportA, err := New(Config{SessionID: aSession.ID, Address: aSession.ClientIP, PacketKey: keyA, IdentityKey: privA, Peers: []Peer{{SessionID: bSession.ID, DeviceID: bSession.DeviceID, Address: bSession.ClientIP, IdentityKey: pubB}}, Conn: connA})
	if err != nil {
		t.Fatal(err)
	}
	transportB, err := New(Config{SessionID: bSession.ID, Address: bSession.ClientIP, PacketKey: keyB, IdentityKey: privB, Peers: []Peer{{SessionID: aSession.ID, DeviceID: aSession.DeviceID, Address: aSession.ClientIP, IdentityKey: pubA}}, Conn: connB})
	if err != nil {
		t.Fatal(err)
	}
	if err = transportA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err = transportB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer transportA.Close()
	defer transportB.Close()
	handshakeCtx, handshakeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer handshakeCancel()
	if err = transportA.WaitSecure(handshakeCtx); err != nil {
		t.Fatalf("A handshake: %v", err)
	}
	if err = transportB.WaitSecure(handshakeCtx); err != nil {
		t.Fatalf("B handshake: %v", err)
	}
	if err = transportA.Send(ctx, testIPv4Packet(aSession.ClientIP, bSession.ClientIP)); err != nil {
		t.Fatalf("A send: %v", err)
	}
	received, err := transportB.Receive(handshakeCtx)
	if err != nil {
		t.Fatalf("B receive: %v", err)
	}
	if !bytes.Equal(received, testIPv4Packet(aSession.ClientIP, bSession.ClientIP)) {
		t.Fatalf("B got changed packet %x", received)
	}
	if err = transportB.Send(ctx, testIPv4Packet(bSession.ClientIP, aSession.ClientIP)); err != nil {
		t.Fatalf("B send: %v", err)
	}
	received, err = transportA.Receive(handshakeCtx)
	if err != nil {
		t.Fatalf("A receive: %v", err)
	}
	if !bytes.Equal(received, testIPv4Packet(bSession.ClientIP, aSession.ClientIP)) {
		t.Fatalf("A got changed packet %x", received)
	}
	cancel()
	select {
	case <-agentDone:
	case <-time.After(2 * time.Second):
		t.Fatal("relay packet agent did not stop")
	}
}

func testIPv4Packet(source, destination netip.Addr) []byte {
	packet := make([]byte, 20)
	packet[0], packet[3] = 0x45, 20
	src, dst := source.As4(), destination.As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	checksum := ^uint16(sum)
	packet[10], packet[11] = byte(checksum>>8), byte(checksum)
	return packet
}
