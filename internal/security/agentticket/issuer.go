// Package agentticket signs short-lived, room-scoped enrollment credentials.
// These credentials are deliberately separate from player login JWTs.
package agentticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	identityusecase "lanmesh/internal/usecase/identity"
)

const (
	Issuer   = "lanmesh-agent-ticket"
	Audience = "lanmesh-relay-agent"
	TokenUse = "room-enrollment"
	TTL      = 2 * time.Minute
)

var ErrInvalidSecret = errors.New("agent ticket secret must contain at least 32 bytes")

type Claims struct {
	DeviceID string `json:"device_id"`
	RoomID   string `json:"room_id"`
	Nonce    string `json:"nonce"`
	TokenUse string `json:"token_use"`
	jwt.RegisteredClaims
}

type IssuerService struct {
	privateKey ed25519.PrivateKey
	now        func() time.Time
}

func New(secret string) (*IssuerService, error) {
	if len([]byte(secret)) < 32 {
		return nil, ErrInvalidSecret
	}
	seed := sha256.Sum256([]byte("lanmesh-agent-ticket-ed25519-v1\x00" + secret))
	return &IssuerService{privateKey: ed25519.NewKeyFromSeed(seed[:]), now: time.Now}, nil
}

// PublicKey returns the verification key that may be deployed to relay agents.
// The signing key remains in the control plane.
func (s *IssuerService) PublicKey() ed25519.PublicKey {
	publicKey, _ := s.privateKey.Public().(ed25519.PublicKey)
	return append(ed25519.PublicKey(nil), publicKey...)
}

func (s *IssuerService) Issue(userID, deviceID, roomID string) (identityusecase.IssuedTicket, error) {
	if userID == "" || deviceID == "" || roomID == "" {
		return identityusecase.IssuedTicket{}, errors.New("ticket subject, device, and room are required")
	}
	var nonceBytes [24]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return identityusecase.IssuedTicket{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	expires := now.Add(TTL)
	claims := Claims{
		DeviceID: deviceID,
		RoomID:   roomID,
		Nonce:    hex.EncodeToString(nonceBytes[:]),
		TokenUse: TokenUse,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    Issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expires),
			ID:        hex.EncodeToString(nonceBytes[:]),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(s.privateKey)
	if err != nil {
		return identityusecase.IssuedTicket{}, err
	}
	return identityusecase.IssuedTicket{Token: token, ExpiresAt: expires}, nil
}

// Parse verifies the ticket signature, issuer, audience, and time claims. A
// relay enrollment adapter must additionally recheck current device and room
// membership state; a valid signature alone does not authorize a live session.
func (s *IssuerService) Parse(token string) (Claims, error) {
	return ParseWithPublicKey(token, s.PublicKey())
}

// ParseWithPublicKey verifies tickets without giving relay agents the ability
// to mint new credentials.
func ParseWithPublicKey(token string, publicKey ed25519.PublicKey) (Claims, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Claims{}, errors.New("invalid agent ticket verification key")
	}
	parsed, err := jwt.ParseWithClaims(token, &Claims{}, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
			return nil, errors.New("unexpected ticket signing algorithm")
		}
		return publicKey, nil
	}, jwt.WithIssuer(Issuer), jwt.WithAudience(Audience), jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !parsed.Valid {
		return Claims{}, errors.New("invalid agent ticket")
	}
	claims, ok := parsed.Claims.(*Claims)
	if !ok || claims.TokenUse != TokenUse || claims.Subject == "" || claims.DeviceID == "" || claims.RoomID == "" || len(claims.Nonce) != 48 || claims.ID != claims.Nonce {
		return Claims{}, errors.New("invalid agent ticket claims")
	}
	if claims.IssuedAt == nil || claims.NotBefore == nil || claims.ExpiresAt == nil || claims.ExpiresAt.Before(claims.IssuedAt.Time) || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > TTL {
		return Claims{}, errors.New("invalid agent ticket lifetime")
	}
	if _, err := hex.DecodeString(claims.Nonce); err != nil {
		return Claims{}, errors.New("invalid agent ticket nonce")
	}
	return *claims, nil
}
