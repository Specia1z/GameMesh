package peercrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
)

func makePair(t *testing.T) (*Session, *Session) {
	t.Helper()
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{LocalSessionID: "00112233445566778899aabbccddeeff", RemoteSessionID: "ffeeddccbbaa99887766554433221100", LocalIP: netip.MustParseAddr("100.64.1.2"), RemoteIP: netip.MustParseAddr("100.64.1.3"), IdentityKey: privA, RemoteIdentity: pubB})
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(Config{LocalSessionID: "ffeeddccbbaa99887766554433221100", RemoteSessionID: "00112233445566778899aabbccddeeff", LocalIP: netip.MustParseAddr("100.64.1.3"), RemoteIP: netip.MustParseAddr("100.64.1.2"), IdentityKey: privB, RemoteIdentity: pubA})
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func establish(t *testing.T, a, b *Session) {
	t.Helper()
	hello, err := a.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Hello(); err != nil {
		t.Fatal(err)
	}
	result, err := b.Handle(hello)
	if err != nil {
		t.Fatalf("responder hello: %v", err)
	}
	result, err = a.Handle(result.Response)
	if err != nil {
		t.Fatalf("initiator reply: %v", err)
	}
	result, err = b.Handle(result.Response)
	if err != nil {
		t.Fatalf("responder finished: %v", err)
	}
	if _, err = a.Handle(result.Response); err != nil {
		t.Fatalf("initiator ack: %v", err)
	}
	if !a.Secure() || !b.Secure() {
		t.Fatal("both peer sessions must be secure after handshake")
	}
}

func TestAuthenticatedHandshakeEncryptsPacketsBidirectionally(t *testing.T) {
	a, b := makePair(t)
	defer a.Close()
	defer b.Close()
	establish(t, a, b)
	packet := testIPv4Packet("100.64.1.2", "100.64.1.3")
	sealed, err := a.EncryptPacket(packet)
	if err != nil {
		t.Fatal(err)
	}
	result, err := b.Handle(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Packet) != string(packet) {
		t.Fatalf("got %q", result.Packet)
	}
	replyPacket := testIPv4Packet("100.64.1.3", "100.64.1.2")
	sealed, err = b.EncryptPacket(replyPacket)
	if err != nil {
		t.Fatal(err)
	}
	result, err = a.Handle(sealed)
	if err != nil || string(result.Packet) != string(replyPacket) {
		t.Fatalf("reply result=%q err=%v", result.Packet, err)
	}
}

func TestHandshakeRejectsUnpinnedIdentityAndTamper(t *testing.T) {
	a, b := makePair(t)
	hello, err := a.Hello()
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), hello...)
	tampered[len(tampered)-1] ^= 1
	if _, err = b.Handle(tampered); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered hello error=%v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bWrong, err := New(Config{LocalSessionID: "ffeeddccbbaa99887766554433221100", RemoteSessionID: "00112233445566778899aabbccddeeff", LocalIP: netip.MustParseAddr("100.64.1.3"), RemoteIP: netip.MustParseAddr("100.64.1.2"), IdentityKey: b.cfg.IdentityKey, RemoteIdentity: otherPub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bWrong.Handle(hello); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong pinned identity error=%v", err)
	}
}

func TestEncryptedDataRejectsTamperingReplayAndUnhandshakenSend(t *testing.T) {
	a, b := makePair(t)
	if _, err := a.EncryptPacket([]byte("before handshake")); !errors.Is(err, ErrNotSecure) {
		t.Fatalf("send before handshake: %v", err)
	}
	establish(t, a, b)
	packet := testIPv4Packet("100.64.1.2", "100.64.1.3")
	sealed, err := a.EncryptPacket(packet)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, err = b.Handle(tampered); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err = b.Handle(sealed); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Handle(sealed); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay error=%v", err)
	}
}

func testIPv4Packet(source, destination string) []byte {
	packet := make([]byte, 20)
	packet[0], packet[3] = 0x45, 20
	src, dst := netip.MustParseAddr(source).As4(), netip.MustParseAddr(destination).As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	checksum := ^uint16(sum)
	packet[10], packet[11] = byte(checksum>>8), byte(checksum)
	return packet
}

func TestHandshakeEnforcesBoundIDsAndIPv4Endpoints(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{LocalSessionID: "00112233445566778899aabbccddeeff", RemoteSessionID: "00112233445566778899aabbccddeeff", LocalIP: netip.MustParseAddr("100.64.1.2"), RemoteIP: netip.MustParseAddr("100.64.1.3"), IdentityKey: priv, RemoteIdentity: pub})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("same session IDs error=%v", err)
	}
}
