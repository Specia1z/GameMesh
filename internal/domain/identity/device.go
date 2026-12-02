// Package identity contains identity-owned device types and validation rules.
// It intentionally has no HTTP, persistence, or token-signing dependencies.
package identity

import (
	"bytes"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxDevicesPerUser = 10

var (
	ErrInvalidDeviceName   = errors.New("invalid device name")
	ErrDeviceLimit         = errors.New("device limit reached")
	ErrDeviceNotFound      = errors.New("device not found")
	ErrUserNotFound        = errors.New("user not found")
	ErrDeviceRevoked       = errors.New("device revoked")
	ErrForbidden           = errors.New("device or room authorization denied")
	ErrUserInactive        = errors.New("user is inactive")
	ErrIdentityKeyConflict = errors.New("device identity key cannot be changed")
)

type Device struct {
	ID                string     `json:"id"`
	OwnerID           string     `json:"owner_id"`
	Name              string     `json:"name"`
	IdentityPublicKey []byte     `json:"-"`
	CreatedAt         time.Time  `json:"created_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
}

// RoomPeer is peer discovery data returned by the authenticated control plane.
// The packet relay must never be the source of trust for identity public keys.
type RoomPeer struct {
	SessionID         string
	DeviceID          string
	ClientIP          string
	IdentityPublicKey []byte
}

func NormalizeDeviceName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 {
		return "", ErrInvalidDeviceName
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", ErrInvalidDeviceName
		}
	}
	return name, nil
}

func (d Device) Active() bool { return d.RevokedAt == nil }

func IdentityKeyRegistrationMessage(deviceID string, publicKey []byte) []byte {
	var message bytes.Buffer
	message.WriteString("lanmesh-device-identity-key-v1\x00")
	message.WriteString(deviceID)
	message.Write(publicKey)
	return message.Bytes()
}
