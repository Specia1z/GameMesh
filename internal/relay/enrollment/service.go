// Package enrollment consumes room-scoped agent tickets and creates bounded
// authorization sessions. UDP packet forwarding remains a separate package.
package enrollment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const (
	MaxTicketLifetime = 2 * time.Minute
	SessionTTL        = 15 * time.Minute
)

var (
	ErrInvalidTicket   = errors.New("invalid enrollment ticket")
	ErrTicketReplay    = errors.New("enrollment ticket already redeemed")
	ErrUnauthorized    = errors.New("enrollment authorization denied")
	ErrSessionActive   = errors.New("device already has an active room session")
	ErrSessionNotFound = errors.New("enrollment session not found")
)

type TicketClaims struct {
	UserID   string
	DeviceID string
	RoomID   string
	Nonce    string
	Expires  time.Time
}

type TicketVerifier interface {
	Verify(string) (TicketClaims, error)
}

type Session struct {
	ID          string     `json:"session_id"`
	UserID      string     `json:"user_id"`
	DeviceID    string     `json:"device_id"`
	RoomID      string     `json:"room_id"`
	RoomNetwork string     `json:"room_network"`
	ClientIP    netip.Addr `json:"client_ip"`
	PacketKey   []byte     `json:"-"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
}

type Repository interface {
	RedeemEnrollment(context.Context, TicketClaims, Session, time.Time) (Session, error)
	CloseEnrollment(context.Context, string, time.Time) error
	ValidateEnrollment(context.Context, string, time.Time) (Session, error)
	PruneEnrollment(context.Context, time.Time) error
	ListActiveEnrollments(context.Context, time.Time) ([]Session, error)
	ResetRelaySessions(context.Context, time.Time) error
}

type Service struct {
	verifier TicketVerifier
	repo     Repository
	now      func() time.Time
}

func New(verifier TicketVerifier, repo Repository) *Service {
	return &Service{verifier: verifier, repo: repo, now: time.Now}
}

func (s *Service) Enroll(ctx context.Context, rawTicket string) (Session, error) {
	if s == nil || s.verifier == nil || s.repo == nil {
		return Session{}, ErrInvalidTicket
	}
	rawTicket = strings.TrimSpace(rawTicket)
	if rawTicket == "" || len(rawTicket) > 8192 {
		return Session{}, ErrInvalidTicket
	}
	claims, err := s.verifier.Verify(rawTicket)
	if err != nil || claims.UserID == "" || claims.DeviceID == "" || claims.RoomID == "" || len(claims.UserID) > 128 || len(claims.DeviceID) > 128 || len(claims.RoomID) > 128 || len(claims.Nonce) != 48 {
		return Session{}, ErrInvalidTicket
	}
	if _, err := hex.DecodeString(claims.Nonce); err != nil {
		return Session{}, ErrInvalidTicket
	}
	now := s.now().UTC()
	if !claims.Expires.After(now) || claims.Expires.After(now.Add(MaxTicketLifetime)) {
		return Session{}, ErrInvalidTicket
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return Session{}, err
	}
	packetKey := make([]byte, 32)
	if _, err := rand.Read(packetKey); err != nil {
		return Session{}, err
	}
	session := Session{
		ID:        hex.EncodeToString(randomID[:]),
		UserID:    claims.UserID,
		DeviceID:  claims.DeviceID,
		RoomID:    claims.RoomID,
		PacketKey: packetKey,
		CreatedAt: now,
		ExpiresAt: now.Add(SessionTTL),
	}
	result, err := s.repo.RedeemEnrollment(ctx, claims, session, now)
	if err != nil {
		for i := range packetKey {
			packetKey[i] = 0
		}
		return Session{}, err
	}
	for i := range packetKey {
		packetKey[i] = 0
	}
	return result, nil
}

func (s *Service) Close(ctx context.Context, sessionID string) error {
	if s == nil || s.repo == nil {
		return ErrSessionNotFound
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ErrSessionNotFound
	}
	return s.repo.CloseEnrollment(ctx, sessionID, s.now().UTC())
}

// Validate rechecks persisted session, account, device, and room membership.
// The relay packet agent refreshes active sessions periodically and fails
// closed if it cannot refresh authorization state.
func (s *Service) Validate(ctx context.Context, sessionID string) (Session, error) {
	if s == nil || s.repo == nil {
		return Session{}, ErrSessionNotFound
	}
	return s.repo.ValidateEnrollment(ctx, strings.TrimSpace(sessionID), s.now().UTC())
}

func (s *Service) ActiveSessions(ctx context.Context) ([]Session, error) {
	if s == nil || s.repo == nil {
		return nil, ErrSessionNotFound
	}
	return s.repo.ListActiveEnrollments(ctx, s.now().UTC())
}
