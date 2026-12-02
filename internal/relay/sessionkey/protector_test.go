package sessionkey

import (
	"bytes"
	"testing"
)

func TestProtectorRoundTripAndAuthenticatesCiphertext(t *testing.T) {
	p, err := New("relay-protector-test-key-with-32bytes-min")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	ciphertext, err := p.Seal(key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, key) {
		t.Fatal("ciphertext contains clear session key")
	}
	plain, err := p.Open(ciphertext)
	if err != nil || !bytes.Equal(plain, key) {
		t.Fatalf("round trip: %x %v", plain, err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	if _, err := p.Open(ciphertext); err == nil {
		t.Fatal("tampered packet key ciphertext accepted")
	}
}

func TestRoomKeysAreStableAndIsolated(t *testing.T) {
	secret := "relay-protector-test-key-with-32bytes-min"
	a, err := DeriveRoomKey(secret, "room-a")
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := DeriveRoomKey(secret, "room-a")
	b, _ := DeriveRoomKey(secret, "room-b")
	if !bytes.Equal(a, a2) {
		t.Fatal("room key derivation should be stable across relay/API instances")
	}
	if bytes.Equal(a, b) {
		t.Fatal("distinct rooms must have different packet keys")
	}
}
