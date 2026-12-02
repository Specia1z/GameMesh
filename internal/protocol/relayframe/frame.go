// Package relayframe defines the authenticated outer envelope used between
// game clients and the UDP relay. Payload bytes are opaque ciphertext: this
// codec authenticates routing metadata, but deliberately does not decrypt them.
package relayframe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
)

const (
	Version = 1
	// 40-byte IPv6 + 8-byte UDP + 53-byte frame header + 1360-byte
	// payload + 32-byte tag = 1493 bytes, below the 1500-byte MTU.
	MaxPayloadSize = 1360
	HeaderSize     = 2 + 1 + 16 + 16 + 8 + 4 + 4 + 2
	TagSize        = sha256.Size
	MaxFrameSize   = HeaderSize + MaxPayloadSize + TagSize
)

var (
	magic             = [2]byte{'L', 'M'}
	ErrMalformedFrame = errors.New("malformed relay frame")
	ErrInvalidKey     = errors.New("invalid relay frame key")
	ErrAuthentication = errors.New("relay frame authentication failed")
)

type Frame struct {
	SessionID       string
	OriginSessionID string
	Sequence        uint64
	Source          netip.Addr
	Dest            netip.Addr
	Payload         []byte
}

func Encode(frame Frame, key []byte) ([]byte, error) {
	if len(key) < 32 {
		return nil, ErrInvalidKey
	}
	if frame.Sequence == 0 || !frame.Source.Is4() || !frame.Dest.Is4() || len(frame.Payload) == 0 || len(frame.Payload) > MaxPayloadSize {
		return nil, ErrMalformedFrame
	}
	sessionID, err := hex.DecodeString(frame.SessionID)
	if err != nil || len(sessionID) != 16 {
		return nil, ErrMalformedFrame
	}
	originText := frame.OriginSessionID
	if originText == "" {
		originText = frame.SessionID
	}
	originID, err := hex.DecodeString(originText)
	if err != nil || len(originID) != 16 {
		return nil, ErrMalformedFrame
	}
	out := make([]byte, HeaderSize+len(frame.Payload)+TagSize)
	copy(out[:2], magic[:])
	out[2] = Version
	copy(out[3:19], sessionID)
	copy(out[19:35], originID)
	binary.BigEndian.PutUint64(out[35:43], frame.Sequence)
	source := frame.Source.As4()
	dest := frame.Dest.As4()
	copy(out[43:47], source[:])
	copy(out[47:51], dest[:])
	binary.BigEndian.PutUint16(out[51:53], uint16(len(frame.Payload)))
	copy(out[HeaderSize:], frame.Payload)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(out[:len(out)-TagSize])
	copy(out[len(out)-TagSize:], mac.Sum(nil))
	return out, nil
}

func SessionID(raw []byte) (string, error) {
	if len(raw) < HeaderSize+TagSize || len(raw) > MaxFrameSize || raw[0] != magic[0] || raw[1] != magic[1] || raw[2] != Version {
		return "", ErrMalformedFrame
	}
	return hex.EncodeToString(raw[3:19]), nil
}

func Decode(raw, key []byte) (Frame, error) {
	if len(key) < 32 {
		return Frame{}, ErrInvalidKey
	}
	if _, err := SessionID(raw); err != nil {
		return Frame{}, err
	}
	payloadLen := int(binary.BigEndian.Uint16(raw[51:53]))
	if payloadLen == 0 || payloadLen > MaxPayloadSize || len(raw) != HeaderSize+payloadLen+TagSize {
		return Frame{}, ErrMalformedFrame
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw[:len(raw)-TagSize])
	if !hmac.Equal(mac.Sum(nil), raw[len(raw)-TagSize:]) {
		return Frame{}, ErrAuthentication
	}
	var source, dest [4]byte
	copy(source[:], raw[43:47])
	copy(dest[:], raw[47:51])
	return Frame{
		SessionID:       hex.EncodeToString(raw[3:19]),
		OriginSessionID: hex.EncodeToString(raw[19:35]),
		Sequence:        binary.BigEndian.Uint64(raw[35:43]),
		Source:          netip.AddrFrom4(source),
		Dest:            netip.AddrFrom4(dest),
		Payload:         append([]byte(nil), raw[HeaderSize:HeaderSize+payloadLen]...),
	}, nil
}

type ReplayWindow struct {
	initialized bool
	maximum     uint64
	bitmap      uint64
}

func (w *ReplayWindow) Accept(sequence uint64) bool {
	if sequence == 0 {
		return false
	}
	if !w.initialized {
		w.initialized, w.maximum, w.bitmap = true, sequence, 1
		return true
	}
	if sequence > w.maximum {
		shift := sequence - w.maximum
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maximum = sequence
		return true
	}
	distance := w.maximum - sequence
	if distance >= 64 {
		return false
	}
	bit := uint64(1) << distance
	if w.bitmap&bit != 0 {
		return false
	}
	w.bitmap |= bit
	return true
}
