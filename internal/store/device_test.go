package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	identitydomain "lanmesh/internal/domain/identity"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/security/agentticket"
)

func TestMemoryRoomPeerRosterAndSessionCloseRequireOwnerRoomMembership(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer m.Close()
	if err := m.UpsertGame(ctx, Game{ID: "game", Name: "Game", MaxMembers: 8, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	password, _ := HashPassword("{{SECRET_8cw468xu}}device-test-password")
	owner, err := m.CreateUser(ctx, "owner-roompeer@example.test", "Owner", password, "player")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := m.CreateUser(ctx, "peer-roompeer@example.test", "Peer", password, "player")
	if err != nil {
		t.Fatal(err)
	}
	room, err := m.CreateRoom(ctx, owner.ID, "game", "Room", "local", 4, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerDevice, err := m.RegisterDevice(ctx, owner.ID, "Owner device")
	if err != nil {
		t.Fatal(err)
	}
	peerDevice, err := m.RegisterDevice(ctx, peer.ID, "Peer device")
	if err != nil {
		t.Fatal(err)
	}
	ownerPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	peerPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if err = m.RegisterDeviceIdentityKey(ctx, owner.ID, ownerDevice.ID, ownerPublic); err != nil {
		t.Fatal(err)
	}
	if err = m.RegisterDeviceIdentityKey(ctx, peer.ID, peerDevice.ID, peerPublic); err != nil {
		t.Fatal(err)
	}
	issuer, _ := agentticket.New(enrollmentTestSecret)
	verifier, _ := enrollment.NewEd25519TicketVerifier(issuer.PublicKey())
	service := enrollment.New(verifier, m)
	ownerTicket, _ := issuer.Issue(owner.ID, ownerDevice.ID, room.ID)
	ownerSession, err := service.Enroll(ctx, ownerTicket.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.RoomPeers(ctx, peer.ID, peerDevice.ID, room.ID, ownerSession.ID, time.Now()); !errors.Is(err, identitydomain.ErrForbidden) {
		t.Fatalf("nonmember roster query: %v", err)
	}
	if err = m.CloseRoomSession(ctx, peer.ID, peerDevice.ID, room.ID, ownerSession.ID, time.Now()); !errors.Is(err, identitydomain.ErrForbidden) {
		t.Fatalf("foreign session close: %v", err)
	}
	if _, err = m.JoinRoom(ctx, peer.ID, room.ID, ""); err != nil {
		t.Fatal(err)
	}
	peerTicket, _ := issuer.Issue(peer.ID, peerDevice.ID, room.ID)
	peerSession, err := service.Enroll(ctx, peerTicket.Token)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := m.RoomPeers(ctx, owner.ID, ownerDevice.ID, room.ID, ownerSession.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(roster) != 1 || roster[0].SessionID != peerSession.ID || roster[0].ClientIP != peerSession.ClientIP.String() || !bytes.Equal(roster[0].IdentityPublicKey, peerPublic) {
		t.Fatalf("bad authenticated roster: %+v", roster)
	}
	if err = m.CloseRoomSession(ctx, owner.ID, ownerDevice.ID, room.ID, ownerSession.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Validate(ctx, ownerSession.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("closed session still validates: %v", err)
	}
}

func TestMemoryDeviceLimitAndRevocation(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer m.Close()
	hash, err := HashPassword("{{SECRET_8cw468xu}}device-test-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := m.CreateUser(ctx, "devices@example.test", "Devices", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	devices := make([]identitydomain.Device, 0, identitydomain.MaxDevicesPerUser)
	for i := 0; i < identitydomain.MaxDevicesPerUser; i++ {
		device, err := m.RegisterDevice(ctx, user.ID, "device")
		if err != nil {
			t.Fatalf("register device %d: %v", i, err)
		}
		devices = append(devices, device)
	}
	if _, err := m.RegisterDevice(ctx, user.ID, "overflow"); !errors.Is(err, identitydomain.ErrDeviceLimit) {
		t.Fatalf("expected device limit error, got %v", err)
	}
	if err := m.RevokeDevice(ctx, user.ID, devices[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RegisterDevice(ctx, user.ID, "replacement"); err != nil {
		t.Fatalf("revocation should free a device slot: %v", err)
	}
	listed, err := m.ListDevices(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != identitydomain.MaxDevicesPerUser+1 {
		t.Fatalf("list should include historical revoked device; got %d", len(listed))
	}
	var revokedFound bool
	for _, listedDevice := range listed {
		if listedDevice.ID == devices[0].ID && listedDevice.RevokedAt != nil {
			revokedFound = true
		}
	}
	if !revokedFound {
		t.Fatal("revoked device missing revocation timestamp")
	}
	if err := m.RevokeDevice(ctx, "another-user", devices[0].ID); !errors.Is(err, identitydomain.ErrDeviceNotFound) {
		t.Fatalf("foreign owner revoke should be hidden as not-found; got %v", err)
	}
}

func TestMemoryDeviceLimitIsAtomicUnderConcurrentRegistration(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer m.Close()
	hash, err := HashPassword("{{SECRET_8cw468xu}}device-test-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := m.CreateUser(ctx, "concurrent-devices@example.test", "Concurrent", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	const attempts = identitydomain.MaxDevicesPerUser * 3
	var wg sync.WaitGroup
	var successCount int
	var countMu sync.Mutex
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, registerErr := m.RegisterDevice(ctx, user.ID, "parallel"); registerErr == nil {
				countMu.Lock()
				successCount++
				countMu.Unlock()
			} else if !errors.Is(registerErr, identitydomain.ErrDeviceLimit) {
				t.Errorf("unexpected concurrent registration error: %v", registerErr)
			}
		}()
	}
	wg.Wait()
	if successCount != identitydomain.MaxDevicesPerUser {
		t.Fatalf("registered %d devices under concurrency, want limit %d", successCount, identitydomain.MaxDevicesPerUser)
	}
}

func TestMemoryDeviceRegistrationRejectsSuspendedUser(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer m.Close()
	hash, _ := HashPassword("{{SECRET_8cw468xu}}device-test-password")
	user, err := m.CreateUser(ctx, "suspended-devices@example.test", "Suspended", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetUserStatus(ctx, user.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RegisterDevice(ctx, user.ID, "device"); !errors.Is(err, identitydomain.ErrUserInactive) {
		t.Fatalf("expected inactive-user error, got %v", err)
	}
}
