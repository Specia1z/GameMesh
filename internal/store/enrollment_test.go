package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/security/agentticket"
)

const enrollmentTestSecret = "enrollment-test-signing-key-material-more-than-32-bytes"

func setupEnrollmentTest(t *testing.T) (*Memory, *enrollment.Service, string, string, string) {
	t.Helper()
	ctx := context.Background()
	m := NewMemory()
	if err := m.UpsertGame(ctx, Game{ID: "game", Name: "Game", MaxMembers: 8, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword("{{SECRET_79qmmlf6}}password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := m.CreateUser(ctx, "relay@example.test", "Relay user", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	room, err := m.CreateRoom(ctx, user.ID, "game", "Relay room", "local", 4, "")
	if err != nil {
		t.Fatal(err)
	}
	device, err := m.RegisterDevice(ctx, user.ID, "Relay device")
	if err != nil {
		t.Fatal(err)
	}
	identityPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.RegisterDeviceIdentityKey(ctx, user.ID, device.ID, identityPublicKey); err != nil {
		t.Fatal(err)
	}
	issuer, err := agentticket.New(enrollmentTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := enrollment.NewEd25519TicketVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return m, enrollment.New(verifier, m), user.ID, room.ID, device.ID
}

func makeEnrollmentTicket(t *testing.T, service *agentticket.IssuerService, user, device, room string) string {
	t.Helper()
	issued, err := service.Issue(user, device, room)
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

func TestMemoryEnrollmentConsumesTicketAndRevalidatesSession(t *testing.T) {
	m, service, user, room, device := setupEnrollmentTest(t)
	defer m.Close()
	issuer, _ := agentticket.New(enrollmentTestSecret)
	token := makeEnrollmentTicket(t, issuer, user, device, room)
	session, err := service.Enroll(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if session.UserID != user || session.DeviceID != device || session.RoomID != room {
		t.Fatalf("session scope mismatch: %+v", session)
	}
	if got := session.ExpiresAt.Sub(session.CreatedAt); got != enrollment.SessionTTL {
		t.Fatalf("session lifetime=%v want=%v", got, enrollment.SessionTTL)
	}
	if _, err := service.Enroll(context.Background(), token); !errors.Is(err, enrollment.ErrTicketReplay) {
		t.Fatalf("replayed ticket error=%v", err)
	}
	if _, err := service.Validate(context.Background(), session.ID); err != nil {
		t.Fatalf("valid session was rejected: %v", err)
	}

	// A fresh ticket still cannot create a second live session for the same
	// device and room. Closing the first session releases that slot.
	second := makeEnrollmentTicket(t, issuer, user, device, room)
	if _, err := service.Enroll(context.Background(), second); !errors.Is(err, enrollment.ErrSessionActive) {
		t.Fatalf("second active session error=%v", err)
	}
	if err := service.Close(context.Background(), session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(context.Background(), session.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("closed session validation error=%v", err)
	}
	if _, err := service.Enroll(context.Background(), second); !errors.Is(err, enrollment.ErrTicketReplay) {
		t.Fatalf("ticket denied by active-session limit must remain consumed: %v", err)
	}
	third := makeEnrollmentTicket(t, issuer, user, device, room)
	newSession, err := service.Enroll(context.Background(), third)
	if err != nil {
		t.Fatalf("fresh ticket should work after close: %v", err)
	}
	if _, err := service.Validate(context.Background(), newSession.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeDevice(context.Background(), user, device); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(context.Background(), newSession.ID); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("revoked device validation error=%v", err)
	}
}

func TestMemoryPrunerRemovesExpiredSessionsAndConsumedTicketRecords(t *testing.T) {
	m, service, user, room, device := setupEnrollmentTest(t)
	defer m.Close()
	issuer, _ := agentticket.New(enrollmentTestSecret)
	session, err := service.Enroll(context.Background(), makeEnrollmentTicket(t, issuer, user, device, room))
	if err != nil {
		t.Fatal(err)
	}
	pruneAt := session.ExpiresAt.Add(time.Second)
	if err := m.PruneEnrollment(context.Background(), pruneAt); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(context.Background(), session.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("pruned session still exists: %v", err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.enrollmentSessions) != 0 || len(m.consumedTickets) != 0 {
		t.Fatalf("pruner retained expired records: sessions=%d tickets=%d", len(m.enrollmentSessions), len(m.consumedTickets))
	}
}

func TestMemoryEnrollmentValidationClosesSuspendedUserAndClosedRoomSessions(t *testing.T) {
	t.Run("suspended user", func(t *testing.T) {
		m, service, user, room, device := setupEnrollmentTest(t)
		defer m.Close()
		issuer, _ := agentticket.New(enrollmentTestSecret)
		session, err := service.Enroll(context.Background(), makeEnrollmentTicket(t, issuer, user, device, room))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetUserStatus(context.Background(), user, "suspended"); err != nil {
			t.Fatal(err)
		}
		if _, err := service.Validate(context.Background(), session.ID); !errors.Is(err, enrollment.ErrUnauthorized) {
			t.Fatalf("suspended account validation error=%v", err)
		}
	})
	t.Run("closed room", func(t *testing.T) {
		m, service, user, roomID, device := setupEnrollmentTest(t)
		defer m.Close()
		issuer, _ := agentticket.New(enrollmentTestSecret)
		session, err := service.Enroll(context.Background(), makeEnrollmentTicket(t, issuer, user, device, roomID))
		if err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		room := m.rooms[roomID]
		room.Status = "closed"
		m.rooms[roomID] = room
		m.mu.Unlock()
		if _, err := service.Validate(context.Background(), session.ID); !errors.Is(err, enrollment.ErrUnauthorized) {
			t.Fatalf("closed room validation error=%v", err)
		}
	})
}

func TestMemoryEnrollmentIsSingleUseUnderConcurrency(t *testing.T) {
	m, service, user, room, device := setupEnrollmentTest(t)
	defer m.Close()
	issuer, _ := agentticket.New(enrollmentTestSecret)
	token := makeEnrollmentTicket(t, issuer, user, device, room)
	const attempts = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	var accepted, replayed int
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := service.Enroll(context.Background(), token)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				accepted++
			case errors.Is(err, enrollment.ErrTicketReplay):
				replayed++
			default:
				t.Errorf("unexpected redemption result: %v", err)
			}
		}()
	}
	wg.Wait()
	if accepted != 1 || replayed != attempts-1 {
		t.Fatalf("accepted=%d replayed=%d; want one accept and %d replays", accepted, replayed, attempts-1)
	}
}

func TestMemoryEnrollmentRejectsNonMemberAndExpiredTicket(t *testing.T) {
	m, service, user, room, device := setupEnrollmentTest(t)
	defer m.Close()
	issuer, _ := agentticket.New(enrollmentTestSecret)
	hash, err := HashPassword("{{SECRET_79qmmlf6}}password")
	if err != nil {
		t.Fatal(err)
	}
	guest, err := m.CreateUser(context.Background(), "guest-relay@example.test", "Guest", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	guestDevice, err := m.RegisterDevice(context.Background(), guest.ID, "Guest device")
	if err != nil {
		t.Fatal(err)
	}
	nonMember := makeEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room)
	if _, err := service.Enroll(context.Background(), nonMember); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("nonmember enrollment error=%v", err)
	}
	if err := m.CloseEnrollment(context.Background(), "unused", time.Now()); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("unknown close error=%v", err)
	}
	expired := enrollment.TicketClaims{UserID: user, DeviceID: device, RoomID: room, Nonce: "expired", Expires: time.Now().Add(-time.Second)}
	proposed := enrollment.Session{ID: "expired-session", UserID: user, DeviceID: device, RoomID: room, CreatedAt: time.Now()}
	if _, err := m.RedeemEnrollment(context.Background(), expired, proposed, time.Now()); !errors.Is(err, enrollment.ErrInvalidTicket) {
		t.Fatalf("expired redemption error=%v", err)
	}
}
