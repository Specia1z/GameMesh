package sessionhub

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"lanmesh/internal/protocol/relayframe"
	"lanmesh/internal/relay/enrollment"
)

func testSession(id, user, room, ip string) enrollment.Session {
	return enrollment.Session{ID: id, UserID: user, DeviceID: "device-" + user, RoomID: room, ClientIP: netip.MustParseAddr(ip), PacketKey: make([]byte, 32), ExpiresAt: time.Now().Add(time.Minute)}
}

func TestHubPinsSessionSourceEnforcesReplayAndIsolatesRooms(t *testing.T) {
	h := New()
	sender := testSession("00112233445566778899aabbccddeeff", "u1", "room1", "100.64.1.2")
	dest := testSession("ffeeddccbbaa99887766554433221100", "u2", "room1", "100.64.1.3")
	other := testSession("11223344556677889900aabbccddeeff", "u3", "room2", "100.64.2.3")
	for _, s := range []enrollment.Session{sender, dest, other} {
		if err := h.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	frame := relayframe.Frame{SessionID: sender.ID, OriginSessionID: sender.ID, Sequence: 1, Source: sender.ClientIP, Dest: dest.ClientIP, Payload: []byte("ciphertext")}
	if err := h.Accept(frame, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := h.Accept(frame, time.Now()); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate frame accepted: %v", err)
	}
	frame.Sequence = 2
	frame.OriginSessionID = other.ID
	if err := h.Accept(frame, time.Now()); !errors.Is(err, ErrSourceAddress) {
		t.Fatalf("forged origin accepted: %v", err)
	}
	peers, err := h.Destinations(sender, dest.ClientIP, time.Now())
	if err != nil || len(peers) != 1 || peers[0].ID != dest.ID {
		t.Fatalf("same-room route returned %+v, %v", peers, err)
	}
	if _, err := h.Destinations(sender, other.ClientIP, time.Now()); !errors.Is(err, ErrDestination) {
		t.Fatalf("cross-room route accepted: %v", err)
	}
}

func TestHubRejectsKeylessAndExpiredSessionsAndRemovesRevoked(t *testing.T) {
	h := New()
	s := testSession("00112233445566778899aabbccddeeff", "u", "room", "100.64.1.2")
	s.PacketKey = nil
	if err := h.Register(s); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("keyless session accepted: %v", err)
	}
	s = testSession("00112233445566778899aabbccddeeff", "u", "room", "100.64.1.2")
	if err := h.Register(s); err != nil {
		t.Fatal(err)
	}
	h.RemoveInactive(map[string]struct{}{})
	if _, _, err := h.Key(s.ID, time.Now()); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("revoked session remains: %v", err)
	}
	if err := h.Register(s); err != nil {
		t.Fatal(err)
	}
	h.RemoveExpired(s.ExpiresAt.Add(time.Second))
	if _, _, err := h.Key(s.ID, time.Now()); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("expired session remains: %v", err)
	}
}
