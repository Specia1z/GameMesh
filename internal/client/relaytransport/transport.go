// Package relaytransport implements the client side of the authenticated UDP
// relay envelope and carries signed peer handshakes plus end-to-end ciphertext.
package relaytransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"lanmesh/internal/client/peercrypto"
	"lanmesh/internal/protocol/relayframe"
	"lanmesh/internal/virtualif"
)

const (
	MaxPeers               = 32
	ReadBufferSize         = relayframe.MaxFrameSize + 1
	HandshakeRetryInterval = 700 * time.Millisecond
)

var (
	ErrInvalidConfig = errors.New("invalid relay transport configuration")
	ErrNotStarted    = errors.New("relay transport is not started")
	ErrNoPeer        = errors.New("no secure peer for packet destination")
)

type Peer struct {
	SessionID   string
	DeviceID    string
	Address     netip.Addr
	IdentityKey ed25519.PublicKey
}

type Config struct {
	SessionID   string
	Address     netip.Addr
	PacketKey   []byte
	IdentityKey ed25519.PrivateKey
	Peers       []Peer
	Conn        *net.UDPConn
}

type peerState struct {
	mu        sync.Mutex
	peer      Peer
	session   *peercrypto.Session
	hello     []byte
	lastAlive atomic.Int64
	lastSent  atomic.Int64
}

func (p *peerState) secure() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.session.Secure() }
func (p *peerState) encrypt(packet []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.session.EncryptPacket(packet)
}
func (p *peerState) keepalive() (bool, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.session.Secure() {
		return false, append([]byte(nil), p.hello...), nil
	}
	payload, err := p.session.EncryptKeepalive()
	return true, payload, err
}
func (p *peerState) handle(payload []byte) (peercrypto.Result, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	result, err := p.session.Handle(payload)
	secure := p.session.Secure()
	if err == nil && secure {
		p.lastAlive.Store(time.Now().UnixNano())
	}
	return result, secure, err
}
func (p *peerState) alive(now time.Time) bool {
	last := p.lastAlive.Load()
	return p.secure() && last > 0 && now.Sub(time.Unix(0, last)) < 10*time.Second
}

func (p *peerState) secureHello(now time.Time) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.session.Secure() {
		if len(p.hello) == 0 {
			return nil, nil
		}
		if sent := p.lastSent.Load(); sent > 0 && now.Sub(time.Unix(0, sent)) < HandshakeRetryInterval {
			return nil, nil
		}
		p.lastSent.Store(now.UnixNano())
		return append([]byte(nil), p.hello...), nil
	}
	if sent := p.lastSent.Load(); sent > 0 && now.Sub(time.Unix(0, sent)) < 3*time.Second {
		return nil, nil
	}
	payload, err := p.session.EncryptKeepalive()
	if err == nil {
		p.lastSent.Store(now.UnixNano())
	}
	return payload, err
}

func (p *peerState) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.session.Close()
	p.lastAlive.Store(0)
}

func (p *peerState) restart(config peercrypto.Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.session.Close()
	session, err := peercrypto.New(config)
	if err != nil {
		return err
	}
	localID, err := hex.DecodeString(config.LocalSessionID)
	if err != nil {
		session.Close()
		return err
	}
	remoteID, err := hex.DecodeString(config.RemoteSessionID)
	if err != nil {
		session.Close()
		return err
	}
	var hello []byte
	if bytes.Compare(localID, remoteID) < 0 {
		hello, err = session.Hello()
		if err != nil {
			session.Close()
			return err
		}
	}
	p.session, p.hello = session, hello
	p.lastAlive.Store(0)
	p.lastSent.Store(0)
	return nil
}

type Transport struct {
	conn               *net.UDPConn
	sessionID          string
	localID            []byte
	localIP            netip.Addr
	packetKey          []byte
	identityPrivateKey ed25519.PrivateKey
	peers              map[string]*peerState
	byIP               map[netip.Addr]*peerState
	peerMu             sync.RWMutex
	updateMu           sync.Mutex
	mu                 sync.Mutex
	sequence           uint64
	replay             relayframe.ReplayWindow
	started            bool
	closed             bool
	secureCh           chan struct{}
	secureOnce         sync.Once
	packets            chan []byte
	done               chan struct{}
	closeOnce          sync.Once
}

var _ virtualif.SecurePacketTransport = (*Transport)(nil)

func New(config Config) (*Transport, error) {
	id, err := hex.DecodeString(config.SessionID)
	if err != nil || len(id) != 16 || !config.Address.Is4() || len(config.PacketKey) != 32 || len(config.IdentityKey) != ed25519.PrivateKeySize || config.Conn == nil || len(config.Peers) > MaxPeers {
		return nil, ErrInvalidConfig
	}
	localPrefix := netip.PrefixFrom(config.Address, 24).Masked()
	t := &Transport{conn: config.Conn, sessionID: config.SessionID, localID: id, localIP: config.Address, packetKey: append([]byte(nil), config.PacketKey...), identityPrivateKey: append(ed25519.PrivateKey(nil), config.IdentityKey...), peers: map[string]*peerState{}, byIP: map[netip.Addr]*peerState{}, secureCh: make(chan struct{}), packets: make(chan []byte, 256), done: make(chan struct{})}
	for _, peer := range config.Peers {
		peerID, decodeErr := hex.DecodeString(peer.SessionID)
		if decodeErr != nil || len(peerID) != 16 || peer.SessionID == config.SessionID || !peer.Address.Is4() || !localPrefix.Contains(peer.Address) || len(peer.IdentityKey) != ed25519.PublicKeySize {
			return nil, ErrInvalidConfig
		}
		if _, ok := t.peers[peer.SessionID]; ok {
			return nil, ErrInvalidConfig
		}
		if _, ok := t.byIP[peer.Address]; ok {
			return nil, ErrInvalidConfig
		}
		session, e := peercrypto.New(peercrypto.Config{LocalSessionID: config.SessionID, RemoteSessionID: peer.SessionID, LocalIP: config.Address, RemoteIP: peer.Address, IdentityKey: config.IdentityKey, RemoteIdentity: peer.IdentityKey})
		if e != nil {
			return nil, ErrInvalidConfig
		}
		hello, e := session.Hello()
		if e != nil {
			return nil, e
		}
		state := &peerState{peer: peer, session: session, hello: hello}
		t.peers[peer.SessionID] = state
		t.byIP[peer.Address] = state
	}
	return t, nil
}

func (t *Transport) Start(ctx context.Context) error {
	t.mu.Lock()
	if t.started || t.closed {
		t.mu.Unlock()
		return ErrInvalidConfig
	}
	t.started = true
	t.mu.Unlock()
	t.peerMu.RLock()
	peers := make([]*peerState, 0, len(t.peers))
	for _, peer := range t.peers {
		peers = append(peers, peer)
	}
	t.peerMu.RUnlock()
	for _, peer := range peers {
		_ = t.sendPayload(peer.peer.SessionID, peer.hello)
	}
	go t.readLoop(ctx)
	go t.handshakeLoop(ctx)
	return nil
}

func (t *Transport) Secure() bool {
	t.mu.Lock()
	closed, started := t.closed, t.started
	t.mu.Unlock()
	t.peerMu.RLock()
	peers := make([]*peerState, 0, len(t.peers))
	for _, peer := range t.peers {
		peers = append(peers, peer)
	}
	t.peerMu.RUnlock()
	if closed || !started || len(peers) == 0 {
		return false
	}
	for _, peer := range peers {
		if peer.alive(time.Now()) {
			t.secureOnce.Do(func() { close(t.secureCh) })
			return true
		}
	}
	return false
}

func (t *Transport) SecurePeers() []Peer {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	var out []Peer
	for _, state := range t.peers {
		if state.alive(time.Now()) {
			p := state.peer
			p.IdentityKey = append(ed25519.PublicKey(nil), p.IdentityKey...)
			out = append(out, p)
		}
	}
	return out
}

func (t *Transport) SecurePeerAddresses() []netip.Addr {
	peers := t.SecurePeers()
	out := make([]netip.Addr, 0, len(peers))
	for _, peer := range peers {
		out = append(out, peer.Address)
	}
	return out
}

func (t *Transport) WaitSecure(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	if t.Secure() {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.done:
		return ErrNotStarted
	case <-t.secureCh:
		return nil
	}
}

func (t *Transport) Send(ctx context.Context, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !t.Secure() {
		return peercrypto.ErrNotSecure
	}
	if len(packet) < 20 || packet[0]>>4 != 4 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return peercrypto.ErrInvalidMessage
	}
	var destination [4]byte
	copy(destination[:], packet[16:20])
	t.peerMu.RLock()
	peer := t.byIP[netip.AddrFrom4(destination)]
	t.peerMu.RUnlock()
	if peer == nil || !peer.alive(time.Now()) {
		return ErrNoPeer
	}
	sealed, err := peer.encrypt(packet)
	if err != nil {
		return err
	}
	return t.sendPayload(peer.peer.SessionID, sealed)
}

func (t *Transport) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-t.packets:
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, ErrNotStarted
	}
}

func (t *Transport) sendPayload(destination string, payload []byte) error {
	t.peerMu.RLock()
	peer := t.peers[destination]
	t.peerMu.RUnlock()
	if peer == nil {
		return ErrNoPeer
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrNotStarted
	}
	if t.sequence == ^uint64(0) {
		t.mu.Unlock()
		return ErrNotStarted
	}
	t.sequence++
	sequence := t.sequence
	key := append([]byte(nil), t.packetKey...)
	t.mu.Unlock()
	frame, err := relayframe.Encode(relayframe.Frame{SessionID: t.sessionID, OriginSessionID: t.sessionID, Sequence: sequence, Source: t.localIP, Dest: peer.peer.Address, Payload: payload}, key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return err
	}
	_, err = t.conn.Write(frame)
	return err
}

func (t *Transport) readLoop(ctx context.Context) {
	buf := make([]byte, ReadBufferSize)
	for {
		_ = t.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := t.conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-ctx.Done():
					return
				case <-t.done:
					return
				default:
					continue
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.done:
				return
			default:
				t.fail()
				return
			}
		}
		if n <= 0 || n >= len(buf) {
			continue
		}
		t.handleDatagram(append([]byte(nil), buf[:n]...))
	}
}

func (t *Transport) handleDatagram(raw []byte) {
	t.mu.Lock()
	key := append([]byte(nil), t.packetKey...)
	t.mu.Unlock()
	frame, err := relayframe.Decode(raw, key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return
	}
	if frame.SessionID != t.sessionID || frame.Dest != t.localIP {
		return
	}
	t.peerMu.RLock()
	peer := t.peers[frame.OriginSessionID]
	t.peerMu.RUnlock()
	if peer == nil || frame.Source != peer.peer.Address {
		return
	}
	t.mu.Lock()
	if !t.replay.Accept(frame.Sequence) {
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	result, _, err := peer.handle(frame.Payload)
	if err != nil {
		return
	}
	if len(result.Response) > 0 {
		_ = t.sendPayload(peer.peer.SessionID, result.Response)
	}
	if len(result.Packet) > 0 {
		select {
		case t.packets <- result.Packet:
		default:
		}
	}
	_ = t.Secure()
}

func (t *Transport) handshakeLoop(ctx context.Context) {
	ticker := time.NewTicker(HandshakeRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.fail()
			return
		case <-t.done:
			return
		case <-ticker.C:
			t.peerMu.RLock()
			peers := make([]*peerState, 0, len(t.peers))
			for _, peer := range t.peers {
				peers = append(peers, peer)
			}
			t.peerMu.RUnlock()
			for _, peer := range peers {
				now := time.Now()
				if peer.secure() && !peer.alive(now) && peer.lastAlive.Load() > 0 {
					cfg := peercrypto.Config{LocalSessionID: t.sessionID, RemoteSessionID: peer.peer.SessionID, LocalIP: t.localIP, RemoteIP: peer.peer.Address, IdentityKey: t.identityPrivateKey, RemoteIdentity: peer.peer.IdentityKey}
					if err := peer.restart(cfg); err != nil {
						continue
					}
				}
				payload, err := peer.secureHello(now)
				if err == nil && payload != nil {
					_ = t.sendPayload(peer.peer.SessionID, payload)
				}
			}
		}
	}
}

// UpdatePeers replaces the signed roster for this room. Removed sessions lose
// their AEAD state; new sessions begin their own pinned handshake immediately.
func (t *Transport) UpdatePeers(roster []Peer) error {
	t.updateMu.Lock()
	defer t.updateMu.Unlock()
	if len(roster) > MaxPeers {
		return ErrInvalidConfig
	}
	localPrefix := netip.PrefixFrom(t.localIP, 24).Masked()
	newPeers := make(map[string]*peerState, len(roster))
	newByIP := make(map[netip.Addr]*peerState, len(roster))
	t.peerMu.RLock()
	old := t.peers
	t.peerMu.RUnlock()
	for _, peer := range roster {
		id, err := hex.DecodeString(peer.SessionID)
		if err != nil || len(id) != 16 || peer.SessionID == t.sessionID || !peer.Address.Is4() || !localPrefix.Contains(peer.Address) || len(peer.IdentityKey) != ed25519.PublicKeySize {
			return ErrInvalidConfig
		}
		if _, ok := newPeers[peer.SessionID]; ok {
			return ErrInvalidConfig
		}
		if _, ok := newByIP[peer.Address]; ok {
			return ErrInvalidConfig
		}
		if prior, ok := old[peer.SessionID]; ok && prior.peer.Address == peer.Address && bytes.Equal(prior.peer.IdentityKey, peer.IdentityKey) && prior.alive(time.Now()) {
			newPeers[peer.SessionID] = prior
			newByIP[peer.Address] = prior
			continue
		}
		session, err := peercrypto.New(peercrypto.Config{LocalSessionID: t.sessionID, RemoteSessionID: peer.SessionID, LocalIP: t.localIP, RemoteIP: peer.Address, IdentityKey: t.identityPrivateKey, RemoteIdentity: peer.IdentityKey})
		if err != nil {
			return err
		}
		hello, err := session.Hello()
		if err != nil {
			session.Close()
			return err
		}
		state := &peerState{peer: peer, session: session, hello: hello}
		newPeers[peer.SessionID] = state
		newByIP[peer.Address] = state
	}
	t.mu.Lock()
	started := t.started
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return ErrNotStarted
	}
	t.peerMu.Lock()
	old = t.peers
	t.peers = newPeers
	t.byIP = newByIP
	t.peerMu.Unlock()
	for id, state := range old {
		if replacement, ok := newPeers[id]; !ok || replacement.session != state.session {
			state.close()
		}
	}
	if started {
		for _, state := range newPeers {
			if !state.session.Secure() {
				_ = t.sendPayload(state.peer.SessionID, state.hello)
			}
		}
	}
	return nil
}

func (t *Transport) fail() { _ = t.Close() }

func (t *Transport) Close() error {
	var closeErr error
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.mu.Unlock()
		close(t.done)
		closeErr = t.conn.Close()
		for i := range t.packetKey {
			t.packetKey[i] = 0
		}
		t.peerMu.Lock()
		for _, peer := range t.peers {
			peer.session.Close()
		}
		t.peers = map[string]*peerState{}
		t.byIP = map[netip.Addr]*peerState{}
		t.peerMu.Unlock()
		for i := range t.identityPrivateKey {
			t.identityPrivateKey[i] = 0
		}
	})
	return closeErr
}
