// Package peercrypto implements authenticated X25519 handshakes and pairwise
// AES-GCM packet protection. Peer identity keys must be obtained from an
// authenticated control-plane roster and pinned by the caller.
package peercrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"sync"

	"golang.org/x/crypto/hkdf"
	"lanmesh/internal/protocol/relayframe"
)

const (
	Version        = 1
	MaxPacketSize  = 1280
	wireHeaderSize = 5
	helloSize      = wireHeaderSize + 16 + 16 + 32 + 32 + ed25519.SignatureSize
	replySize      = wireHeaderSize + 16 + 16 + 32 + 32 + 32 + ed25519.SignatureSize
	sealedHeader   = wireHeaderSize + 8
)

var (
	ErrInvalidConfig  = errors.New("invalid peer crypto configuration")
	ErrInvalidMessage = errors.New("invalid peer handshake message")
	ErrAuthentication = errors.New("peer handshake authentication failed")
	ErrNotSecure      = errors.New("peer session is not secure")
	ErrReplay         = errors.New("encrypted peer packet replayed")
	ErrPacketTooLarge = errors.New("encrypted peer packet exceeds MTU")
)

var wireMagic = [3]byte{'L', 'M', 'P'}

type Config struct {
	LocalSessionID  string
	RemoteSessionID string
	LocalIP         netip.Addr
	RemoteIP        netip.Addr
	IdentityKey     ed25519.PrivateKey
	RemoteIdentity  ed25519.PublicKey
}

type Result struct {
	Response []byte
	Packet   []byte
	Alive    bool
}

type Session struct {
	mu       sync.Mutex
	cfg      Config
	localID  []byte
	remoteID []byte

	localEphemeral *ecdh.PrivateKey
	localNonce     [32]byte
	hello          []byte
	remoteHello    []byte
	reply          []byte
	transcript     [32]byte
	sendAEAD       cipher.AEAD
	receiveAEAD    cipher.AEAD
	sendSequence   uint64
	replay         relayframe.ReplayWindow
	secure         bool
	closed         bool
	finished       []byte
	ack            []byte
	helloHistory   [][32]byte
}

func New(config Config) (*Session, error) {
	localID, err := decodeID(config.LocalSessionID)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	remoteID, err := decodeID(config.RemoteSessionID)
	if err != nil || config.LocalSessionID == config.RemoteSessionID || !config.LocalIP.Is4() || !config.RemoteIP.Is4() || len(config.IdentityKey) != ed25519.PrivateKeySize || len(config.RemoteIdentity) != ed25519.PublicKeySize {
		return nil, ErrInvalidConfig
	}
	if config.LocalIP == config.RemoteIP {
		return nil, ErrInvalidConfig
	}
	return &Session{cfg: cloneConfig(config), localID: localID, remoteID: remoteID}, nil
}

func cloneConfig(c Config) Config {
	c.IdentityKey = append(ed25519.PrivateKey(nil), c.IdentityKey...)
	c.RemoteIdentity = append(ed25519.PublicKey(nil), c.RemoteIdentity...)
	return c
}

func decodeID(id string) ([]byte, error) {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 16 {
		return nil, ErrInvalidConfig
	}
	return b, nil
}

// Peek exposes only the signed/encrypted message's session routing identifiers.
// Call Handle on the selected pinned peer session before trusting the contents.
func Peek(raw []byte) (kind byte, sourceSessionID, destinationSessionID string, err error) {
	if len(raw) < wireHeaderSize+32 || raw[0] != wireMagic[0] || raw[1] != wireMagic[1] || raw[2] != wireMagic[2] || raw[3] != Version {
		return 0, "", "", ErrInvalidMessage
	}
	return raw[4], hex.EncodeToString(raw[5:21]), hex.EncodeToString(raw[21:37]), nil
}

func (s *Session) Secure() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secure && !s.closed
}

// Hello returns the stable signed hello used for retransmission. Both peers
// send one at startup to let the relay learn their UDP endpoint. The lower
// session ID is the deterministic handshake initiator; the other hello serves
// endpoint discovery only and is ignored by that initiator.
func (s *Session) Hello() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrNotSecure
	}
	if s.hello != nil {
		return append([]byte(nil), s.hello...), nil
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if _, err = rand.Read(s.localNonce[:]); err != nil {
		return nil, err
	}
	unsigned := make([]byte, helloSize-ed25519.SignatureSize)
	putHeader(unsigned, 1)
	copy(unsigned[5:21], s.localID)
	copy(unsigned[21:37], s.remoteID)
	copy(unsigned[37:69], eph.PublicKey().Bytes())
	copy(unsigned[69:101], s.localNonce[:])
	sig := ed25519.Sign(s.cfg.IdentityKey, signedBytes("lanmesh-peer-hello-v1", unsigned))
	s.hello = append(unsigned, sig...)
	s.localEphemeral = eph
	return append([]byte(nil), s.hello...), nil
}

// Handle authenticates a peer control/data message. At most one response is
// returned; a non-nil Packet is an authenticated/decrypted IPv4 payload.
func (s *Session) Handle(raw []byte) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(raw) < wireHeaderSize || raw[0] != wireMagic[0] || raw[1] != wireMagic[1] || raw[2] != wireMagic[2] || raw[3] != Version {
		return Result{}, ErrInvalidMessage
	}
	switch raw[4] {
	case 1:
		return s.handleHello(raw)
	case 2:
		return s.handleReply(raw)
	case 3:
		return s.handleFinished(raw)
	case 4:
		return s.handleAck(raw)
	case 5:
		return s.handleData(raw)
	case 6:
		return s.handleData(raw)
	case 7:
		return s.handleData(raw)
	default:
		return Result{}, ErrInvalidMessage
	}
}

func (s *Session) handleHello(raw []byte) (Result, error) {
	if len(raw) != helloSize || !matchesIDs(raw, s.remoteID, s.localID) {
		return Result{}, ErrInvalidMessage
	}
	// The lower session ID is the initiator. The responder is therefore the
	// endpoint with the higher ID and is the only side that answers HELLO.
	if bytesCompare(s.localID, s.remoteID) < 0 {
		return Result{}, nil
	}
	unsigned := raw[:helloSize-ed25519.SignatureSize]
	if !ed25519.Verify(s.cfg.RemoteIdentity, signedBytes("lanmesh-peer-hello-v1", unsigned), raw[len(unsigned):]) {
		return Result{}, ErrAuthentication
	}
	if s.remoteHello != nil {
		if !equal(s.remoteHello, raw) {
			incomingHash := sha256.Sum256(raw)
			for _, oldHash := range s.helloHistory {
				if subtle.ConstantTimeCompare(oldHash[:], incomingHash[:]) == 1 {
					return Result{}, ErrReplay
				}
			}
			oldHash := sha256.Sum256(s.remoteHello)
			s.helloHistory = append(s.helloHistory, oldHash)
			if len(s.helloHistory) > 8 {
				s.helloHistory = s.helloHistory[len(s.helloHistory)-8:]
			}
			s.resetHandshakeState()
		} else {
			return Result{Response: append([]byte(nil), s.reply...)}, nil
		}
	}
	remoteEphemeral, err := ecdh.X25519().NewPublicKey(raw[37:69])
	if err != nil {
		return Result{}, ErrInvalidMessage
	}
	localEphemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Result{}, err
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	unsignedReply := make([]byte, replySize-ed25519.SignatureSize)
	putHeader(unsignedReply, 2)
	copy(unsignedReply[5:21], s.localID)
	copy(unsignedReply[21:37], s.remoteID)
	copy(unsignedReply[37:69], localEphemeral.PublicKey().Bytes())
	copy(unsignedReply[69:101], nonce[:])
	helloHash := sha256.Sum256(raw)
	copy(unsignedReply[101:133], helloHash[:])
	signature := ed25519.Sign(s.cfg.IdentityKey, signedBytes("lanmesh-peer-reply-v1", unsignedReply))
	reply := append(unsignedReply, signature...)
	secret, err := localEphemeral.ECDH(remoteEphemeral)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	s.remoteHello = append([]byte(nil), raw...)
	s.reply = reply
	s.localEphemeral = localEphemeral
	if err = s.deriveKeys(secret, raw, reply, false); err != nil {
		return Result{}, err
	}
	return Result{Response: append([]byte(nil), reply...)}, nil
}

func (s *Session) resetHandshakeState() {
	s.secure = false
	s.sendAEAD = nil
	s.receiveAEAD = nil
	s.localEphemeral = nil
	s.hello = nil
	s.remoteHello = nil
	s.reply = nil
	s.finished = nil
	s.ack = nil
	s.sendSequence = 0
	s.replay = relayframe.ReplayWindow{}
}

func (s *Session) handleReply(raw []byte) (Result, error) {
	if len(raw) != replySize || !matchesIDs(raw, s.remoteID, s.localID) || bytesCompare(s.localID, s.remoteID) > 0 || s.hello == nil || s.localEphemeral == nil {
		return Result{}, ErrInvalidMessage
	}
	if s.finished != nil {
		if s.reply != nil && equal(s.reply, raw) {
			return Result{Response: append([]byte(nil), s.finished...)}, nil
		}
		return Result{}, ErrAuthentication
	}
	unsigned := raw[:replySize-ed25519.SignatureSize]
	helloHash := sha256.Sum256(s.hello)
	if !equal(raw[101:133], helloHash[:]) || !ed25519.Verify(s.cfg.RemoteIdentity, signedBytes("lanmesh-peer-reply-v1", unsigned), raw[len(unsigned):]) {
		return Result{}, ErrAuthentication
	}
	remoteEphemeral, err := ecdh.X25519().NewPublicKey(raw[37:69])
	if err != nil {
		return Result{}, ErrInvalidMessage
	}
	secret, err := s.localEphemeral.ECDH(remoteEphemeral)
	if err != nil {
		return Result{}, ErrAuthentication
	}
	s.reply = append([]byte(nil), raw...)
	if err = s.deriveKeys(secret, s.hello, raw, true); err != nil {
		return Result{}, err
	}
	s.finished, err = s.sealControl(3, []byte("FINI"))
	if err != nil {
		return Result{}, err
	}
	return Result{Response: append([]byte(nil), s.finished...)}, nil
}

func (s *Session) handleFinished(raw []byte) (Result, error) {
	if bytesCompare(s.localID, s.remoteID) < 0 || s.receiveAEAD == nil {
		return Result{}, ErrInvalidMessage
	}
	if s.secure && s.ack != nil {
		if _, err := s.openControl(raw, 3); err != nil {
			return Result{}, err
		}
		return Result{Response: append([]byte(nil), s.ack...)}, nil
	}
	plain, err := s.openControl(raw, 3)
	if err != nil || !equal(plain, []byte("FINI")) {
		return Result{}, ErrAuthentication
	}
	s.ack, err = s.sealControl(4, []byte("ACK!"))
	if err != nil {
		return Result{}, err
	}
	s.secure = true
	return Result{Response: append([]byte(nil), s.ack...)}, nil
}

func (s *Session) handleAck(raw []byte) (Result, error) {
	if bytesCompare(s.localID, s.remoteID) > 0 || s.receiveAEAD == nil || s.finished == nil {
		return Result{}, ErrInvalidMessage
	}
	plain, err := s.openControl(raw, 4)
	if err != nil || !equal(plain, []byte("ACK!")) {
		return Result{}, ErrAuthentication
	}
	s.secure = true
	return Result{}, nil
}

func (s *Session) EncryptPacket(packet []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.secure || s.closed || s.sendAEAD == nil {
		return nil, ErrNotSecure
	}
	if !validIPv4ForPeer(packet, s.cfg.LocalIP, s.cfg.RemoteIP) || len(packet) > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}
	if s.sendSequence == ^uint64(0) {
		return nil, ErrNotSecure
	}
	s.sendSequence++
	return s.seal(5, s.sendSequence, packet, s.sendAEAD, true)
}

func (s *Session) EncryptKeepalive() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.secure || s.closed || s.sendAEAD == nil {
		return nil, ErrNotSecure
	}
	if s.sendSequence == ^uint64(0) {
		return nil, ErrNotSecure
	}
	s.sendSequence++
	return s.seal(6, s.sendSequence, nil, s.sendAEAD, true)
}

func (s *Session) handleData(raw []byte) (Result, error) {
	if !s.secure || s.receiveAEAD == nil || len(raw) < sealedHeader+s.receiveAEAD.Overhead() {
		return Result{}, ErrNotSecure
	}
	sequence := binary.BigEndian.Uint64(raw[wireHeaderSize:sealedHeader])
	if sequence == 0 {
		return Result{}, ErrInvalidMessage
	}
	kind := raw[4]
	if kind != 5 && kind != 6 && kind != 7 {
		return Result{}, ErrInvalidMessage
	}
	plain, err := s.open(raw, kind, sequence, s.receiveAEAD, false)
	if err != nil {
		return Result{}, err
	}
	if kind == 5 && (len(plain) == 0 || len(plain) > MaxPacketSize) {
		return Result{}, ErrPacketTooLarge
	}
	if kind == 5 && !validIPv4ForPeer(plain, s.cfg.RemoteIP, s.cfg.LocalIP) {
		return Result{}, ErrAuthentication
	}
	if kind != 5 && len(plain) != 0 {
		return Result{}, ErrInvalidMessage
	}
	if !s.replay.Accept(sequence) {
		return Result{}, ErrReplay
	}
	if kind == 6 {
		if s.sendSequence == ^uint64(0) {
			return Result{}, ErrNotSecure
		}
		s.sendSequence++
		response, err := s.seal(7, s.sendSequence, nil, s.sendAEAD, true)
		if err != nil {
			return Result{}, err
		}
		return Result{Response: response, Alive: true}, nil
	}
	if kind == 7 {
		return Result{Alive: true}, nil
	}
	return Result{Packet: plain}, nil
}

func validIPv4ForPeer(packet []byte, source, destination netip.Addr) bool {
	if len(packet) < 20 || len(packet) > MaxPacketSize || !source.Is4() || !destination.Is4() || packet[0]>>4 != 4 {
		return false
	}
	hlen := int(packet[0]&0x0f) * 4
	if hlen < 20 || hlen > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	var src, dst [4]byte
	copy(src[:], packet[12:16])
	copy(dst[:], packet[16:20])
	if netip.AddrFrom4(src) != source || netip.AddrFrom4(dst) != destination {
		return false
	}
	var sum uint32
	for i := 0; i < hlen; i += 2 {
		sum += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return sum == 0xffff
}

func (s *Session) sealControl(kind byte, plain []byte) ([]byte, error) {
	return s.seal(kind, 0, plain, s.sendAEAD, true)
}

func (s *Session) openControl(raw []byte, kind byte) ([]byte, error) {
	if len(raw) < sealedHeader+s.receiveAEAD.Overhead() || raw[4] != kind || binary.BigEndian.Uint64(raw[wireHeaderSize:sealedHeader]) != 0 {
		return nil, ErrInvalidMessage
	}
	return s.open(raw, kind, 0, s.receiveAEAD, false)
}

func (s *Session) seal(kind byte, sequence uint64, plain []byte, aead cipher.AEAD, outbound bool) ([]byte, error) {
	if aead == nil {
		return nil, ErrNotSecure
	}
	out := make([]byte, sealedHeader, sealedHeader+len(plain)+aead.Overhead())
	putHeader(out, kind)
	binary.BigEndian.PutUint64(out[wireHeaderSize:sealedHeader], sequence)
	aad := s.additionalData(out[:sealedHeader], outbound)
	out = aead.Seal(out, packetNonce(sequence), plain, aad)
	return out, nil
}

func (s *Session) open(raw []byte, kind byte, sequence uint64, aead cipher.AEAD, outbound bool) ([]byte, error) {
	if aead == nil || len(raw) < sealedHeader+aead.Overhead() || raw[4] != kind || binary.BigEndian.Uint64(raw[wireHeaderSize:sealedHeader]) != sequence {
		return nil, ErrInvalidMessage
	}
	return aead.Open(nil, packetNonce(sequence), raw[sealedHeader:], s.additionalData(raw[:sealedHeader], outbound))
}

func (s *Session) deriveKeys(secret, hello, reply []byte, initiator bool) error {
	hash := sha256.New()
	_, _ = hash.Write(hello)
	_, _ = hash.Write(reply)
	copy(s.transcript[:], hash.Sum(nil))
	keyMaterial := make([]byte, 64)
	info := append([]byte("lanmesh-peer-aead-v1\x00"), s.localID...)
	info = append(info, s.remoteID...)
	if bytesCompare(s.localID, s.remoteID) > 0 {
		info = append([]byte("lanmesh-peer-aead-v1\x00"), s.remoteID...)
		info = append(info, s.localID...)
	}
	reader := hkdf.New(sha256.New, secret, s.transcript[:], info)
	if _, err := io.ReadFull(reader, keyMaterial); err != nil {
		return err
	}
	initiatorKey, err := newAEAD(keyMaterial[:32])
	if err != nil {
		return err
	}
	responderKey, err := newAEAD(keyMaterial[32:])
	if err != nil {
		return err
	}
	if initiator {
		s.sendAEAD, s.receiveAEAD = initiatorKey, responderKey
	} else {
		s.sendAEAD, s.receiveAEAD = responderKey, initiatorKey
	}
	for i := range keyMaterial {
		keyMaterial[i] = 0
	}
	for i := range secret {
		secret[i] = 0
	}
	return nil
}

func (s *Session) additionalData(header []byte, outbound bool) []byte {
	fromID, toID := s.localID, s.remoteID
	fromIP, toIP := s.cfg.LocalIP.As4(), s.cfg.RemoteIP.As4()
	if !outbound {
		fromID, toID = s.remoteID, s.localID
		fromIP, toIP = s.cfg.RemoteIP.As4(), s.cfg.LocalIP.As4()
	}
	data := append([]byte(nil), header...)
	data = append(data, fromID...)
	data = append(data, toID...)
	data = append(data, fromIP[:]...)
	data = append(data, toIP[:]...)
	return data
}

func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.secure = false
	s.sendAEAD, s.receiveAEAD = nil, nil
	if s.localEphemeral != nil {
		s.localEphemeral = nil
	}
	for i := range s.cfg.IdentityKey {
		s.cfg.IdentityKey[i] = 0
	}
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aesNewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func packetNonce(sequence uint64) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return nonce
}

func putHeader(out []byte, kind byte) {
	out[0], out[1], out[2], out[3] = wireMagic[0], wireMagic[1], wireMagic[2], Version
	if len(out) > 4 {
		out[4] = kind
	}
}

func matchesIDs(raw, source, destination []byte) bool {
	return len(raw) >= 37 && equal(raw[5:21], source) && equal(raw[21:37], destination)
}

func signedBytes(domain string, message []byte) []byte {
	return append(append([]byte(domain), 0), message...)
}

func bytesCompare(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

var aesNewCipher = aes.NewCipher
