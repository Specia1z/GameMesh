package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"lanmesh/internal/config"
	identity "lanmesh/internal/domain/identity"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/security/agentticket"
)

const postgresEnrollmentTestSecret = "postgres-integration-agent-ticket-signing-secret-not-for-production-42"

func openPostgresEnrollmentFixture(t *testing.T) (*Postgres, enrollment.Repository, *enrollment.Service, *agentticket.IssuerService, User, Room, identity.Device) {
	t.Helper()
	databaseURL := os.Getenv("LANMESH_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set LANMESH_TEST_DATABASE_URL to run PostgreSQL enrollment integration tests")
	}
	ctx := context.Background()
	repo, closeRepo, err := Open(ctx, configForEnrollmentTest(databaseURL))
	if err != nil {
		t.Fatalf("open PostgreSQL store: %v", err)
	}
	t.Cleanup(closeRepo)
	postgres, ok := repo.(*Postgres)
	if !ok {
		t.Fatalf("Open returned %T, want *Postgres", repo)
	}
	if err := postgres.Migrate(ctx); err != nil {
		t.Fatalf("rerun migrations to check idempotency: %v", err)
	}
	if _, err := postgres.pool.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=COALESCE(closed_at,now())`); err != nil {
		t.Fatal(err)
	}
	enrollmentRepo, ok := any(postgres).(enrollment.Repository)
	if !ok {
		t.Fatal("Postgres does not implement enrollment.Repository")
	}

	passwordHash, err := HashPassword("{{SECRET_zttdju3l}}integration-password")
	if err != nil {
		t.Fatal(err)
	}
	email := fmt.Sprintf("relay-%d@example.test", time.Now().UnixNano())
	user, err := postgres.CreateUser(ctx, email, "Relay integration", passwordHash, "player")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	room, err := postgres.CreateRoom(ctx, user.ID, "minecraft-java", "Enrollment integration", "local", 4, "")
	if err != nil {
		t.Fatalf("create room: %v", err)
	}
	device, err := postgres.RegisterDevice(ctx, user.ID, "Integration relay device")
	if err != nil {
		t.Fatalf("register device: %v", err)
	}
	identityPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = postgres.RegisterDeviceIdentityKey(ctx, user.ID, device.ID, identityPublicKey); err != nil {
		t.Fatalf("register device identity key: %v", err)
	}
	issuer, err := agentticket.New(postgresEnrollmentTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := enrollment.NewEd25519TicketVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return postgres, enrollmentRepo, enrollment.New(verifier, enrollmentRepo), issuer, user, room, device
}

func configForEnrollmentTest(databaseURL string) config.Config {
	return config.Config{
		Mode:                 "test",
		DatabaseURL:          databaseURL,
		JWTSecret:            "{{SECRET_pg_integration_jwt_0123456789}}",
		AgentTicketSecret:    postgresEnrollmentTestSecret,
		RelayPacketKeySecret: "integration-relay-packet-key-secret-32-bytes-minimum",
		JWTIssuer:            "lanmesh-integration-test",
		AdminEmail:           "admin@lanmesh.test",
		AdminPassword:        "{{SECRET_pg_integration_admin_0123456789}}",
	}
}

func issuePostgresEnrollmentTicket(t *testing.T, issuer *agentticket.IssuerService, user, device, room string) string {
	t.Helper()
	issued, err := issuer.Issue(user, device, room)
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

func TestPostgresEnrollmentMigrationsReplayAndSessionLifecycle(t *testing.T) {
	postgres, _, service, issuer, user, room, device := openPostgresEnrollmentFixture(t)
	ctx := context.Background()
	ticket := issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)

	const attempts = 16
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := service.Enroll(ctx, ticket)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	accepted, replayed := 0, 0
	for err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, enrollment.ErrTicketReplay):
			replayed++
		default:
			t.Errorf("unexpected concurrent ticket redemption result: %v", err)
		}
	}
	if accepted != 1 || replayed != attempts-1 {
		t.Fatalf("accepted=%d replayed=%d; want one acceptance and %d replays", accepted, replayed, attempts-1)
	}

	var sessionID string
	if err := postgres.pool.QueryRow(ctx, `SELECT id FROM relay_enrollment_sessions WHERE user_id=$1 AND device_id=$2 AND room_id=$3 AND closed_at IS NULL`, user.ID, device.ID, room.ID).Scan(&sessionID); err != nil {
		t.Fatalf("read created session: %v", err)
	}
	session, err := service.Validate(ctx, sessionID)
	if err != nil {
		t.Fatalf("validate accepted session: %v", err)
	}
	if session.UserID != user.ID || session.DeviceID != device.ID || session.RoomID != room.ID || session.ExpiresAt.Sub(session.CreatedAt) != enrollment.SessionTTL {
		t.Fatalf("unexpected session: %+v", session)
	}
	if len(session.PacketKey) != 32 {
		t.Fatalf("relay packet key length=%d", len(session.PacketKey))
	}
	var storedKey []byte
	if err := postgres.pool.QueryRow(ctx, `SELECT packet_key FROM relay_enrollment_sessions WHERE id=$1`, sessionID).Scan(&storedKey); err != nil {
		t.Fatal(err)
	}
	if len(storedKey) == 0 || bytes.Contains(storedKey, session.PacketKey) {
		t.Fatal("database stored an empty or plaintext relay key")
	}
	secondOpen, secondClose, err := OpenEnrollmentWithPacketKey(ctx, os.Getenv("LANMESH_TEST_DATABASE_URL"), "integration-relay-packet-key-secret-32-bytes-minimum")
	if err != nil {
		t.Fatalf("reopen relay adapter with stable packet-key secret: %v", err)
	}
	defer secondClose()
	reloaded, err := enrollment.NewEd25519TicketVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_ = reloaded
	validSession, err := secondOpen.ValidateEnrollment(ctx, sessionID, time.Now())
	if err != nil || !bytes.Equal(validSession.PacketKey, session.PacketKey) {
		t.Fatalf("relay key did not survive adapter restart: %v", err)
	}

	// A second valid ticket is consumed even when the single-active-session
	// policy rejects its session. It cannot be retried after the slot is freed.
	secondTicket := issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)
	if _, err := service.Enroll(ctx, secondTicket); !errors.Is(err, enrollment.ErrSessionActive) {
		t.Fatalf("expected active-session conflict, got %v", err)
	}
	if err := service.Close(ctx, sessionID); err != nil {
		t.Fatalf("close session: %v", err)
	}
	if _, err := service.Enroll(ctx, secondTicket); !errors.Is(err, enrollment.ErrTicketReplay) {
		t.Fatalf("denied ticket was not consumed: %v", err)
	}
	if _, err := service.Validate(ctx, sessionID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("closed session validation error: %v", err)
	}

	thirdTicket := issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)
	newSession, err := service.Enroll(ctx, thirdTicket)
	if err != nil {
		t.Fatalf("enroll with fresh ticket after close: %v", err)
	}
	if err := postgres.RevokeDevice(ctx, user.ID, device.ID); err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if _, err := service.Validate(ctx, newSession.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("revoked device session should fail: %v", err)
	}
	fourthTicket := issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)
	if _, err := service.Enroll(ctx, fourthTicket); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("revoked device received new session: %v", err)
	}
}

func TestPostgresEnrollmentAllowsOnlyOneConcurrentSessionPerDeviceRoom(t *testing.T) {
	_, _, service, issuer, user, room, device := openPostgresEnrollmentFixture(t)
	ctx := context.Background()
	const attempts = 10
	tickets := make([]string, attempts)
	for i := range tickets {
		tickets[i] = issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)
	}
	start := make(chan struct{})
	results := make(chan error, attempts)
	var wg sync.WaitGroup
	for _, ticket := range tickets {
		wg.Add(1)
		go func(ticket string) {
			defer wg.Done()
			<-start
			_, err := service.Enroll(ctx, ticket)
			results <- err
		}(ticket)
	}
	close(start)
	wg.Wait()
	close(results)
	accepted, activeConflict := 0, 0
	for err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, enrollment.ErrSessionActive):
			activeConflict++
		default:
			t.Errorf("unexpected concurrent session result: %v", err)
		}
	}
	if accepted != 1 || activeConflict != attempts-1 {
		t.Fatalf("accepted=%d active conflicts=%d; want 1 and %d", accepted, activeConflict, attempts-1)
	}
}

func TestPostgresEnrollmentRejectsNonMemberAndSuspendedAccount(t *testing.T) {
	postgres, _, service, issuer, owner, room, _ := openPostgresEnrollmentFixture(t)
	ctx := context.Background()
	passwordHash, err := HashPassword("{{SECRET_zttdju3l}}integration-password")
	if err != nil {
		t.Fatal(err)
	}
	guest, err := postgres.CreateUser(ctx, fmt.Sprintf("guest-%d@example.test", time.Now().UnixNano()), "Guest", passwordHash, "player")
	if err != nil {
		t.Fatal(err)
	}
	guestDevice, err := postgres.RegisterDevice(ctx, guest.ID, "Guest device")
	if err != nil {
		t.Fatal(err)
	}
	guestIdentity, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = postgres.RegisterDeviceIdentityKey(ctx, guest.ID, guestDevice.ID, guestIdentity); err != nil {
		t.Fatalf("register guest identity key: %v", err)
	}
	nonMemberTicket := issuePostgresEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room.ID)
	if _, err := service.Enroll(ctx, nonMemberTicket); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("non-member room ticket should be denied: %v", err)
	}

	ownerTicket := issuePostgresEnrollmentTicket(t, issuer, owner.ID, guestDevice.ID, room.ID)
	if _, err := service.Enroll(ctx, ownerTicket); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("wrong-device-owner ticket should be denied: %v", err)
	}
	if _, err := postgres.JoinRoom(ctx, guest.ID, room.ID, ""); err != nil {
		t.Fatalf("join room for suspended account test: %v", err)
	}
	guestTicket := issuePostgresEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room.ID)
	guestSession, err := service.Enroll(ctx, guestTicket)
	if err != nil {
		t.Fatalf("member device should enroll: %v", err)
	}
	if _, err := postgres.pool.Exec(ctx, `DELETE FROM room_memberships WHERE user_id=$1 AND room_id=$2`, guest.ID, room.ID); err != nil {
		t.Fatalf("remove guest membership: %v", err)
	}
	if _, err := service.Validate(ctx, guestSession.ID); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("removed membership session should fail: %v", err)
	}
	var stillActive bool
	if err := postgres.pool.QueryRow(ctx, `SELECT closed_at IS NULL FROM relay_enrollment_sessions WHERE id=$1`, guestSession.ID).Scan(&stillActive); err != nil {
		t.Fatal(err)
	}
	if stillActive {
		t.Fatal("revoked membership session was not closed")
	}
	if _, err := postgres.JoinRoom(ctx, guest.ID, room.ID, ""); err != nil {
		t.Fatalf("rejoin room before account-suspension test: %v", err)
	}
	guestTicket = issuePostgresEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room.ID)
	guestSession, err = service.Enroll(ctx, guestTicket)
	if err != nil {
		t.Fatalf("re-enroll after membership restored: %v", err)
	}
	if err := postgres.SetUserStatus(ctx, guest.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(ctx, guestSession.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("suspended account session should fail: %v", err)
	}
	newTicket := issuePostgresEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room.ID)
	if _, err := service.Enroll(ctx, newTicket); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatalf("suspended account should not enroll: %v", err)
	}
}

func TestPostgresControlPlaneRoomPeersAndCloseAreSessionScoped(t *testing.T) {
	postgres, _, service, issuer, owner, room, ownerDevice := openPostgresEnrollmentFixture(t)
	ctx := context.Background()
	ownerTicket := issuePostgresEnrollmentTicket(t, issuer, owner.ID, ownerDevice.ID, room.ID)
	ownerSession, err := service.Enroll(ctx, ownerTicket)
	if err != nil {
		t.Fatal(err)
	}
	guestHash, err := HashPassword("{{SECRET_zttdju3l}}integration-password")
	if err != nil {
		t.Fatal(err)
	}
	guest, err := postgres.CreateUser(ctx, fmt.Sprintf("peer-%d@example.test", time.Now().UnixNano()), "Peer", guestHash, "player")
	if err != nil {
		t.Fatal(err)
	}
	guestDevice, err := postgres.RegisterDevice(ctx, guest.ID, "Peer device")
	if err != nil {
		t.Fatal(err)
	}
	guestPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = postgres.RegisterDeviceIdentityKey(ctx, guest.ID, guestDevice.ID, guestPublic); err != nil {
		t.Fatal(err)
	}
	if _, err = postgres.RoomPeers(ctx, guest.ID, guestDevice.ID, room.ID, ownerSession.ID, time.Now()); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("nonmember room roster query: %v", err)
	}
	if _, err = postgres.JoinRoom(ctx, guest.ID, room.ID, ""); err != nil {
		t.Fatal(err)
	}
	guestTicket := issuePostgresEnrollmentTicket(t, issuer, guest.ID, guestDevice.ID, room.ID)
	guestSession, err := service.Enroll(ctx, guestTicket)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := postgres.RoomPeers(ctx, owner.ID, ownerDevice.ID, room.ID, ownerSession.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].SessionID != guestSession.ID || !bytes.Equal(peers[0].IdentityPublicKey, guestPublic) {
		t.Fatalf("incorrect roster: %+v", peers)
	}
	if err = postgres.CloseRoomSession(ctx, guest.ID, guestDevice.ID, room.ID, ownerSession.ID, time.Now()); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("foreign close: %v", err)
	}
	if err = postgres.CloseRoomSession(ctx, owner.ID, ownerDevice.ID, room.ID, ownerSession.ID, time.Now()); err != nil {
		t.Fatalf("close own session: %v", err)
	}
	if _, err = service.Validate(ctx, ownerSession.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("closed session still validates: %v", err)
	}
}

func TestPostgresEnrollmentPrunerDeletesExpiredState(t *testing.T) {
	postgres, enrollmentRepo, service, issuer, user, room, device := openPostgresEnrollmentFixture(t)
	ticket := issuePostgresEnrollmentTicket(t, issuer, user.ID, device.ID, room.ID)
	ticketClaims, err := issuer.Parse(ticket)
	if err != nil {
		t.Fatal(err)
	}
	session, err := service.Enroll(context.Background(), ticket)
	if err != nil {
		t.Fatal(err)
	}
	pruneAt := session.ExpiresAt.Add(time.Second)
	if err := enrollmentRepo.PruneEnrollment(context.Background(), pruneAt); err != nil {
		t.Fatalf("prune expired enrollment state: %v", err)
	}
	if _, err := service.Validate(context.Background(), session.ID); !errors.Is(err, enrollment.ErrSessionNotFound) {
		t.Fatalf("expired session remains valid: %v", err)
	}
	var sessionCount, ticketCount int
	if err := postgres.pool.QueryRow(context.Background(), `SELECT count(*) FROM relay_enrollment_sessions WHERE id=$1 AND closed_at IS NULL`, session.ID).Scan(&sessionCount); err != nil {
		t.Fatal(err)
	}
	if err := postgres.pool.QueryRow(context.Background(), `SELECT count(*) FROM relay_enrollment_tickets WHERE jti=$1`, ticketClaims.ID).Scan(&ticketCount); err != nil {
		t.Fatal(err)
	}
	if sessionCount != 0 || ticketCount != 0 {
		t.Fatalf("expired state was not pruned: sessions=%d tickets=%d", sessionCount, ticketCount)
	}
}
