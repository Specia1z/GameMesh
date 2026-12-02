package enrollment

import (
	"crypto/ed25519"
	"errors"

	"lanmesh/internal/security/agentticket"
)

type Ed25519TicketVerifier struct{ publicKey ed25519.PublicKey }

func NewEd25519TicketVerifier(publicKey ed25519.PublicKey) (*Ed25519TicketVerifier, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 ticket public key")
	}
	return &Ed25519TicketVerifier{publicKey: append(ed25519.PublicKey(nil), publicKey...)}, nil
}

func (v *Ed25519TicketVerifier) Verify(raw string) (TicketClaims, error) {
	claims, err := agentticket.ParseWithPublicKey(raw, v.publicKey)
	if err != nil {
		return TicketClaims{}, err
	}
	return TicketClaims{UserID: claims.Subject, DeviceID: claims.DeviceID, RoomID: claims.RoomID, Nonce: claims.Nonce, Expires: claims.ExpiresAt.Time}, nil
}
