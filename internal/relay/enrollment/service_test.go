package enrollment

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fixedVerifier struct {
	claims TicketClaims
	err    error
}

func (v fixedVerifier) Verify(string) (TicketClaims, error) { return v.claims, v.err }

type fixedRepository struct {
	calls   int
	claims  TicketClaims
	session Session
}

func (r *fixedRepository) RedeemEnrollment(_ context.Context, claims TicketClaims, session Session, _ time.Time) (Session, error) {
	r.calls++
	r.claims, r.session = claims, session
	return session, nil
}
func (*fixedRepository) CloseEnrollment(context.Context, string, time.Time) error { return nil }
func (*fixedRepository) ValidateEnrollment(context.Context, string, time.Time) (Session, error) {
	return Session{}, nil
}
func (*fixedRepository) PruneEnrollment(context.Context, time.Time) error { return nil }
func (*fixedRepository) ListActiveEnrollments(context.Context, time.Time) ([]Session, error) {
	return nil, nil
}
func (*fixedRepository) ResetRelaySessions(context.Context, time.Time) error { return nil }

func TestEnrollRejectsExpiredAndOverlongTicketsBeforePersistence(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		expiry time.Time
	}{
		{name: "expired", expiry: now.Add(-time.Second)},
		{name: "overlong", expiry: now.Add(MaxTicketLifetime + time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &fixedRepository{}
			svc := New(fixedVerifier{claims: TicketClaims{UserID: "u", DeviceID: "d", RoomID: "r", Nonce: "0123456789abcdef0123456789abcdef0123456789abcdef", Expires: tc.expiry}}, repo)
			svc.now = func() time.Time { return now }
			if _, err := svc.Enroll(context.Background(), "signed"); !errors.Is(err, ErrInvalidTicket) {
				t.Fatalf("got %v, want invalid ticket", err)
			}
			if repo.calls != 0 {
				t.Fatal("invalid lifetime reached repository")
			}
		})
	}
}

func TestEnrollBoundsBearerTokenInput(t *testing.T) {
	repo := &fixedRepository{}
	svc := New(fixedVerifier{}, repo)
	if _, err := svc.Enroll(context.Background(), string(make([]byte, 8193))); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("got %v, want invalid ticket", err)
	}
	if repo.calls != 0 {
		t.Fatal("oversized ticket reached repository")
	}
}
