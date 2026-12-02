package relayframe

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestFrameRoundTripAndAuthentication(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	want := Frame{SessionID: "0123456789abcdef0123456789abcdef", OriginSessionID: "0123456789abcdef0123456789abcdef", Sequence: 42, Source: netip.MustParseAddr("100.64.3.2"), Dest: netip.MustParseAddr("100.64.3.3"), Payload: []byte("opaque ciphertext")}
	raw, err := Encode(want, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionID != want.SessionID || got.OriginSessionID != want.OriginSessionID || got.Sequence != want.Sequence || got.Source != want.Source || got.Dest != want.Dest || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("frame mismatch: %+v", got)
	}
	wrongKey := bytes.Repeat([]byte{0x33}, 32)
	if _, err := Decode(raw, wrongKey); err != ErrAuthentication {
		t.Fatalf("wrong key error=%v", err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[31] ^= 1
	if _, err := Decode(tampered, key); err != ErrAuthentication {
		t.Fatalf("tamper error=%v", err)
	}
}

func TestFrameRejectsMalformedAndOversizedDatagrams(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	frame := Frame{SessionID: "0123456789abcdef0123456789abcdef", Sequence: 1, Source: netip.MustParseAddr("100.64.3.2"), Dest: netip.MustParseAddr("100.64.3.3"), Payload: bytes.Repeat([]byte{'x'}, MaxPayloadSize+1)}
	if _, err := Encode(frame, key); err != ErrMalformedFrame {
		t.Fatalf("oversize error=%v", err)
	}
	if _, err := Decode([]byte("bad"), key); err != ErrMalformedFrame {
		t.Fatalf("malformed error=%v", err)
	}
	if _, err := Encode(frame, []byte("weak")); err != ErrInvalidKey {
		t.Fatalf("weak key error=%v", err)
	}
}

func TestRelayCanReauthenticateOpaquePayloadForSameRoomPeer(t *testing.T) {
	roomAKey := bytes.Repeat([]byte{0x11}, 32)
	roomBKey := bytes.Repeat([]byte{0x22}, 32)
	payload := []byte("opaque client-encrypted game packet")
	sender := Frame{SessionID: "00112233445566778899aabbccddeeff", OriginSessionID: "00112233445566778899aabbccddeeff", Sequence: 1, Source: netip.MustParseAddr("100.64.1.2"), Dest: netip.MustParseAddr("100.64.1.3"), Payload: payload}
	incoming, err := Encode(sender, roomAKey)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(incoming, roomAKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Payload, payload) {
		t.Fatal("relay altered opaque payload bytes")
	}
	decoded.SessionID = "ffeeddccbbaa99887766554433221100"
	decoded.OriginSessionID = sender.SessionID
	decoded.Sequence = 7
	forwarded, err := Encode(decoded, roomAKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(forwarded, roomAKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionID == sender.SessionID || got.OriginSessionID != sender.SessionID || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("bad forwarded envelope: %+v", got)
	}
	if _, err := Decode(forwarded, roomBKey); err != ErrAuthentication {
		t.Fatalf("cross-room packet accepted under a different key: %v", err)
	}
}

func TestReplayWindowRejectsDuplicatesAndOldSequences(t *testing.T) {
	var window ReplayWindow
	for _, seq := range []uint64{4, 6, 5, 70} {
		if !window.Accept(seq) {
			t.Fatalf("first sequence %d was rejected", seq)
		}
	}
	for _, seq := range []uint64{0, 4, 5, 6, 6} {
		if window.Accept(seq) {
			t.Fatalf("replayed/old sequence %d was accepted", seq)
		}
	}
}
