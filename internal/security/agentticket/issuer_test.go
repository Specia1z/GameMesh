package agentticket

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestTicketIsRoomAndDeviceBoundAndShortLived(t *testing.T) {
	issuer, err := New(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue("user-1", "device-1", "room-1")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Parse(issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || claims.DeviceID != "device-1" || claims.RoomID != "room-1" || claims.TokenUse != TokenUse {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.Issuer != Issuer || len(claims.Audience) != 1 || claims.Audience[0] != Audience {
		t.Fatalf("wrong trust boundary claims: %+v", claims.RegisteredClaims)
	}
	if _, ok := jwtSigningAlgorithm(issued.Token, "EdDSA"); !ok {
		t.Fatal("ticket must use EdDSA so agents only need a public verification key")
	}
	if len(issuer.PublicKey()) != ed25519.PublicKeySize {
		t.Fatal("missing Ed25519 public verification key")
	}
	if _, err := ParseWithPublicKey(issued.Token, issuer.PublicKey()); err != nil {
		t.Fatalf("public-key verification failed: %v", err)
	}
	if issued.ExpiresAt.Sub(claims.IssuedAt.Time) != TTL {
		t.Fatalf("ticket lifetime = %v, want %v", issued.ExpiresAt.Sub(claims.IssuedAt.Time), TTL)
	}
	if claims.Nonce == "" {
		t.Fatal("missing nonce")
	}
	if claims.ID != claims.Nonce {
		t.Fatal("nonce and JWT ID must match for replay tracking")
	}
	if _, err := issuer.Parse(issued.Token + "x"); err == nil {
		t.Fatal("tampered ticket must fail")
	}
	other, _ := New(strings.Repeat("x", 32))
	if _, err := other.Parse(issued.Token); err == nil {
		t.Fatal("ticket signed under user/other secret must fail")
	}
}

func jwtSigningAlgorithm(raw, want string) (string, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(decoded, &header) != nil {
		return "", false
	}
	return header.Alg, header.Alg == want
}

func TestNewRejectsWeakSecret(t *testing.T) {
	if _, err := New("short"); err != ErrInvalidSecret {
		t.Fatalf("got %v", err)
	}
}

func TestParseRejectsExpiredTicket(t *testing.T) {
	issuer, _ := New(testSecret)
	issuer.now = func() time.Time { return time.Now().Add(-TTL - time.Second) }
	issued, err := issuer.Issue("user", "device", "room")
	if err != nil {
		t.Fatal(err)
	}
	issuer.now = time.Now
	if _, err := issuer.Parse(issued.Token); err == nil {
		t.Fatal("expired ticket must be rejected")
	}
}
