package packetagent

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lanmesh/internal/protocol/relayframe"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/sessionhub"
)

type fakeValidator struct {
	mu       sync.Mutex
	sessions []enrollment.Session
}

func (f *fakeValidator) Validate(context.Context, string) (enrollment.Session, error) {
	return enrollment.Session{}, errors.New("unused")
}
func (f *fakeValidator) ActiveSessions(context.Context) ([]enrollment.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]enrollment.Session(nil), f.sessions...)
	for i := range out {
		out[i].PacketKey = append([]byte(nil), f.sessions[i].PacketKey...)
	}
	return out, nil
}
func (f *fakeValidator) ResetRelaySessions(context.Context, time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = nil
	return nil
}

type captureConn struct {
	mu   sync.Mutex
	data [][]byte
	peer []*net.UDPAddr
}

func (c *captureConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = append(c.data, append([]byte(nil), b...))
	c.peer = append(c.peer, cloneUDPAddr(a))
	return len(b), nil
}

func TestPacketAgentRoutesAuthenticatedOpaquePayloadWithinRoom(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	keyReceiver := bytes.Repeat([]byte{0x77}, 32)
	now := time.Now().Add(time.Minute)
	sender := enrollment.Session{ID: "00112233445566778899aabbccddeeff", UserID: "user-a", DeviceID: "device-a", RoomID: "room-a", ClientIP: netip.MustParseAddr("100.64.1.2"), PacketKey: key, ExpiresAt: now}
	receiver := enrollment.Session{ID: "ffeeddccbbaa99887766554433221100", UserID: "user-b", DeviceID: "device-b", RoomID: "room-a", ClientIP: netip.MustParseAddr("100.64.1.3"), PacketKey: keyReceiver, ExpiresAt: now}
	otherRoom := enrollment.Session{ID: "11223344556677889900aabbccddeeff", UserID: "user-c", DeviceID: "device-c", RoomID: "room-b", ClientIP: netip.MustParseAddr("100.64.2.3"), PacketKey: bytes.Repeat([]byte{0x33}, 32), ExpiresAt: now}
	hub := sessionhub.New()
	for _, s := range []enrollment.Session{sender, receiver, otherRoom} {
		if err := hub.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	validator := &fakeValidator{sessions: []enrollment.Session{sender, receiver, otherRoom}}
	conn := &captureConn{}
	agent, err := New(conn, validator, hub)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Each client must emit an authenticated outbound datagram first so the
	// relay can learn its NAT-mapped UDP endpoint. An unknown virtual destination
	// still binds the sender endpoint but does not get forwarded.
	announce := relayframe.Frame{SessionID: receiver.ID, OriginSessionID: receiver.ID, Sequence: 1, Source: receiver.ClientIP, Dest: netip.MustParseAddr("100.64.1.99"), Payload: []byte("keepalive")}
	announceRaw, err := relayframe.Encode(announce, keyReceiver)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.HandleDatagram(context.Background(), announceRaw, &net.UDPAddr{IP: net.ParseIP("192.0.2.21"), Port: 42000}); !errors.Is(err, sessionhub.ErrDestination) {
		t.Fatalf("receiver endpoint registration result=%v", err)
	}
	payload := []byte("ciphertext: opaque end-to-end game bytes")
	frame := relayframe.Frame{SessionID: sender.ID, OriginSessionID: sender.ID, Sequence: 1, Source: sender.ClientIP, Dest: receiver.ClientIP, Payload: payload}
	raw, err := relayframe.Encode(frame, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.HandleDatagram(context.Background(), raw, &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 41000}); err != nil {
		t.Fatal(err)
	}
	if len(conn.data) != 1 || conn.peer[0].Port != 42000 {
		t.Fatalf("unexpected packet output: %+v", conn.peer)
	}
	forwarded, err := relayframe.Decode(conn.data[0], keyReceiver)
	if err != nil {
		t.Fatal(err)
	}
	if forwarded.SessionID != receiver.ID || forwarded.OriginSessionID != sender.ID || forwarded.Source != sender.ClientIP || forwarded.Dest != receiver.ClientIP || !bytes.Equal(forwarded.Payload, payload) {
		t.Fatalf("forwarded packet mismatch: %+v", forwarded)
	}
	if bytes.Contains(conn.data[0], key) {
		t.Fatal("key leaked into relay packet")
	}
}

func TestPacketAgentLoopbackUDPTwoClients(t *testing.T) {
	key := bytes.Repeat([]byte{0x62}, 32)
	keyB := bytes.Repeat([]byte{0x63}, 32)
	a := enrollment.Session{ID: "00112233445566778899aabbccddeeff", UserID: "a", DeviceID: "da", RoomID: "room", ClientIP: netip.MustParseAddr("100.64.1.2"), PacketKey: key, ExpiresAt: time.Now().Add(time.Minute)}
	b := enrollment.Session{ID: "ffeeddccbbaa99887766554433221100", UserID: "b", DeviceID: "db", RoomID: "room", ClientIP: netip.MustParseAddr("100.64.1.3"), PacketKey: keyB, ExpiresAt: time.Now().Add(time.Minute)}
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	hub := sessionhub.New()
	if err := hub.Register(a); err != nil {
		t.Fatal(err)
	}
	if err := hub.Register(b); err != nil {
		t.Fatal(err)
	}
	validator := &fakeValidator{sessions: []enrollment.Session{a, b}}
	agent, _ := New(listener, validator, hub)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, listener) }()
	clientA, err := net.DialUDP("udp", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientA.Close()
	clientB, err := net.DialUDP("udp", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientB.Close()
	validator.mu.Lock()
	validator.sessions = []enrollment.Session{a, b}
	validator.mu.Unlock()
	// Let the initial session snapshot and then pin the receiver's NAT endpoint.
	time.Sleep(30 * time.Millisecond)
	announce, err := relayframe.Encode(relayframe.Frame{SessionID: b.ID, OriginSessionID: b.ID, Sequence: 1, Source: b.ClientIP, Dest: netip.MustParseAddr("100.64.1.99"), Payload: []byte("keepalive")}, keyB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = clientB.Write(announce); err != nil {
		t.Fatal(err)
	}
	recv := make([]byte, relayframe.MaxFrameSize+1)
	_ = clientB.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _, _ = clientB.ReadFromUDP(recv)
	payload := []byte("opaque UDP integration payload")
	frame, err := relayframe.Encode(relayframe.Frame{SessionID: a.ID, OriginSessionID: a.ID, Sequence: 1, Source: a.ClientIP, Dest: b.ClientIP, Payload: payload}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = clientA.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = clientB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientB.ReadFromUDP(recv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := relayframe.Decode(recv[:n], keyB)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionID != b.ID || got.OriginSessionID != a.ID || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("received wrong UDP frame: %+v", got)
	}
	cancel()
	_ = listener.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay UDP loop did not stop")
	}
}

func TestPacketAgentRejectsTamperReplaySourceSpoofAndCrossRoom(t *testing.T) {
	key := bytes.Repeat([]byte{0x55}, 32)
	keyB := bytes.Repeat([]byte{0x56}, 32)
	a := enrollment.Session{ID: "00112233445566778899aabbccddeeff", UserID: "a", DeviceID: "da", RoomID: "room-a", ClientIP: netip.MustParseAddr("100.64.1.2"), PacketKey: key, ExpiresAt: time.Now().Add(time.Minute)}
	b := enrollment.Session{ID: "ffeeddccbbaa99887766554433221100", UserID: "b", DeviceID: "db", RoomID: "room-a", ClientIP: netip.MustParseAddr("100.64.1.3"), PacketKey: keyB, ExpiresAt: time.Now().Add(time.Minute)}
	c := enrollment.Session{ID: "11223344556677889900aabbccddeeff", UserID: "c", DeviceID: "dc", RoomID: "room-b", ClientIP: netip.MustParseAddr("100.64.2.3"), PacketKey: bytes.Repeat([]byte{0x57}, 32), ExpiresAt: time.Now().Add(time.Minute)}
	hub := sessionhub.New()
	for _, s := range []enrollment.Session{a, b, c} {
		if err := hub.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	validator := &fakeValidator{sessions: []enrollment.Session{a, b, c}}
	conn := &captureConn{}
	agent, _ := New(conn, validator, hub)
	if err := agent.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	announce, err := relayframe.Encode(relayframe.Frame{SessionID: b.ID, OriginSessionID: b.ID, Sequence: 1, Source: b.ClientIP, Dest: netip.MustParseAddr("100.64.1.99"), Payload: []byte("keepalive")}, keyB)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.HandleDatagram(context.Background(), announce, &net.UDPAddr{IP: net.ParseIP("192.0.2.23"), Port: 42003}); !errors.Is(err, sessionhub.ErrDestination) {
		t.Fatalf("receiver registration result=%v", err)
	}
	makeFrame := func(seq uint64, dest netip.Addr) []byte {
		raw, e := relayframe.Encode(relayframe.Frame{SessionID: a.ID, OriginSessionID: a.ID, Sequence: seq, Source: a.ClientIP, Dest: dest, Payload: []byte("encrypted")}, key)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.21"), Port: 42001}
	tampered := makeFrame(1, b.ClientIP)
	tampered[len(tampered)-1] ^= 1
	if err := agent.HandleDatagram(context.Background(), tampered, peer); !errors.Is(err, relayframe.ErrAuthentication) {
		t.Fatalf("tampered packet result=%v", err)
	}
	if err := agent.HandleDatagram(context.Background(), makeFrame(1, b.ClientIP), peer); err != nil {
		t.Fatal(err)
	}
	if err := agent.HandleDatagram(context.Background(), makeFrame(1, b.ClientIP), peer); !errors.Is(err, sessionhub.ErrReplay) {
		t.Fatalf("replay result=%v", err)
	}
	if err := agent.HandleDatagram(context.Background(), makeFrame(2, c.ClientIP), peer); !errors.Is(err, sessionhub.ErrDestination) {
		t.Fatalf("cross-room route result=%v", err)
	}
	if err := agent.HandleDatagram(context.Background(), makeFrame(3, b.ClientIP), &net.UDPAddr{IP: net.ParseIP("192.0.2.22"), Port: 42002}); !errors.Is(err, sessionhub.ErrSourceAddress) {
		t.Fatalf("endpoint-rebind result=%v", err)
	}
	if len(conn.data) != 1 {
		t.Fatalf("unexpected forwarded count=%d", len(conn.data))
	}
}

func TestPacketAgentRemovesSessionAfterRevocationRefresh(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	a := enrollment.Session{ID: "00112233445566778899aabbccddeeff", UserID: "a", DeviceID: "da", RoomID: "room", ClientIP: netip.MustParseAddr("100.64.0.2"), PacketKey: key, ExpiresAt: time.Now().Add(time.Minute)}
	validator := &fakeValidator{sessions: []enrollment.Session{a}}
	agent, _ := New(&captureConn{}, validator, sessionhub.New())
	if err := agent.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	validator.mu.Lock()
	validator.sessions = nil
	validator.mu.Unlock()
	if err := agent.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.hub.Key(a.ID, time.Now()); !errors.Is(err, sessionhub.ErrSessionMissing) {
		t.Fatalf("revoked session remains in relay: %v", err)
	}
}
