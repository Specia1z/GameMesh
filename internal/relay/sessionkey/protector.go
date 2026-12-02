// Package sessionkey protects short-lived relay packet-authentication keys at
// rest. Clients receive their per-session key only over the HTTPS enrollment
// response; PostgreSQL stores only the AEAD ciphertext.
package sessionkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

var ErrInvalidSecret = errors.New("relay packet key secret must contain at least 32 bytes")

type Protector struct{ aead cipher.AEAD }

func New(secret string) (*Protector, error) {
	if len([]byte(secret)) < 32 {
		return nil, ErrInvalidSecret
	}
	key := sha256.Sum256([]byte("lanmesh-relay-session-key-v1\x00" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Protector{aead: aead}, nil
}

// DeriveRoomKey gives all authorized clients in one room the same packet key.
// The key is delivered only over HTTPS enrollment. Distinct room labels derive
// cryptographically independent keys; the relay routes frames only to live
// sessions recorded for the claimed room.
func DeriveRoomKey(secret, roomID string) ([]byte, error) {
	if len([]byte(secret)) < 32 || roomID == "" || len(roomID) > 128 {
		return nil, ErrInvalidSecret
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("lanmesh-room-packet-key-v1\x00"))
	_, _ = mac.Write([]byte(roomID))
	return mac.Sum(nil), nil
}

func (p *Protector) Seal(plaintext []byte) ([]byte, error) {
	if p == nil || p.aead == nil || len(plaintext) != 32 {
		return nil, errors.New("invalid relay packet key")
	}
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return append(nonce, p.aead.Seal(nil, nonce, plaintext, []byte("lanmesh-session-packet-key-v1"))...), nil
}

func (p *Protector) Open(ciphertext []byte) ([]byte, error) {
	if p == nil || p.aead == nil || len(ciphertext) < p.aead.NonceSize()+p.aead.Overhead() {
		return nil, errors.New("invalid encrypted relay packet key")
	}
	nonce := ciphertext[:p.aead.NonceSize()]
	plaintext, err := p.aead.Open(nil, nonce, ciphertext[p.aead.NonceSize():], []byte("lanmesh-session-packet-key-v1"))
	if err != nil || len(plaintext) != 32 {
		return nil, errors.New("invalid encrypted relay packet key")
	}
	return plaintext, nil
}
