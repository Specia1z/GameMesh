// Package packetagent implements an authenticated, bounded UDP forwarding loop.
// It routes opaque payload bytes only; end-to-end game-payload encryption is a
// client responsibility and is not claimed by this relay transport.
package packetagent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"lanmesh/internal/protocol/relayframe"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/sessionhub"
)

const (
	ReadBufferSize         = relayframe.MaxFrameSize + 1
	SessionRefreshInterval = 10 * time.Second
	PerSessionByteRate     = 2 * 1024 * 1024
	PerSessionByteBurst    = 4 * 1024 * 1024
)

type PeerConn interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
}

type SessionValidator interface {
	Validate(context.Context, string) (enrollment.Session, error)
	ActiveSessions(context.Context) ([]enrollment.Session, error)
}

type PacketAgent struct {
	conn      PeerConn
	validator SessionValidator
	hub       *sessionhub.Hub
	mu        sync.Mutex
	endpoints map[string]*net.UDPAddr
	sequences map[string]uint64
	bytes     map[string]*byteBucket
}

type byteBucket struct {
	tokens float64
	last   time.Time
}

func New(conn PeerConn, validator SessionValidator, hub *sessionhub.Hub) (*PacketAgent, error) {
	if conn == nil || validator == nil || hub == nil {
		return nil, errors.New("relay packet dependencies are required")
	}
	return &PacketAgent{conn: conn, validator: validator, hub: hub, endpoints: map[string]*net.UDPAddr{}, sequences: map[string]uint64{}, bytes: map[string]*byteBucket{}}, nil
}

func (a *PacketAgent) Run(ctx context.Context, bind *net.UDPConn) error {
	if bind == nil {
		return errors.New("UDP listener is required")
	}
	refreshCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go a.refreshSessions(refreshCtx)
	buf := make([]byte, ReadBufferSize)
	for {
		if err := bind.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		n, peer, err := bind.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-ctx.Done():
					return nil
				default:
					continue
				}
			}
			if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n == len(buf) || n > relayframe.MaxFrameSize {
			continue
		}
		if err := a.HandleDatagram(ctx, append([]byte(nil), buf[:n]...), peer); err != nil {
			continue
		}
	}
}

func (a *PacketAgent) HandleDatagram(ctx context.Context, raw []byte, peer *net.UDPAddr) error {
	if peer == nil || peer.IP == nil {
		return relayframe.ErrMalformedFrame
	}
	sessionID, err := relayframe.SessionID(raw)
	if err != nil {
		return err
	}
	key, session, err := a.hub.Key(sessionID, time.Now())
	if err != nil {
		return err
	}
	frame, err := relayframe.Decode(raw, key)
	zero(key)
	if err != nil {
		return err
	}
	if frame.OriginSessionID != frame.SessionID {
		return sessionhub.ErrSourceAddress
	}
	clientIP, ok := netip.AddrFromSlice(peer.IP)
	if !ok || !clientIP.Unmap().Is4() {
		return relayframe.ErrMalformedFrame
	}
	a.mu.Lock()
	if endpoint := a.endpoints[session.ID]; endpoint != nil && endpoint.String() != peer.String() {
		a.mu.Unlock()
		return sessionhub.ErrSourceAddress
	}
	a.mu.Unlock()
	if err = a.hub.Accept(frame, time.Now()); err != nil {
		return err
	}
	if !a.allowBytes(session.ID, len(raw), time.Now()) {
		return sessionhub.ErrRateLimit
	}
	a.mu.Lock()
	a.endpoints[session.ID] = cloneUDPAddr(peer)
	a.mu.Unlock()

	peers, err := a.hub.Destinations(session, frame.Dest, time.Now())
	if err != nil {
		return err
	}
	if len(peers) == 0 || len(peers) > sessionhub.MaxPeersPerDatagram {
		return sessionhub.ErrDestination
	}
	for _, target := range peers {
		targetEndpoint := a.endpoint(target.ID)
		if targetEndpoint == nil {
			continue
		}
		targetKey, registered, err := a.hub.Key(target.ID, time.Now())
		if err != nil {
			continue
		}
		seq := a.nextSequence(target.ID)
		out := frame
		out.SessionID = target.ID
		out.OriginSessionID = session.ID
		out.Sequence = seq
		// No decode/decrypt/re-encode of payload: the relay only copies ciphertext
		// after authenticating the outer metadata and checking room/IP membership.
		encoded, err := relayframe.Encode(out, targetKey)
		zero(targetKey)
		if err != nil {
			return err
		}
		if !registered.ClientIP.Is4() || registered.RoomID != session.RoomID || registered.ClientIP != frame.Dest {
			continue
		}
		if !a.hub.AllowForward(target.ID, len(encoded), time.Now()) {
			continue
		}
		if _, err = a.conn.WriteToUDP(encoded, targetEndpoint); err != nil {
			return err
		}
	}
	return nil
}

func (a *PacketAgent) RefreshOnce(ctx context.Context) error {
	sessions, err := a.validator.ActiveSessions(ctx)
	if err != nil {
		return err
	}
	a.hub.RemoveExpired(time.Now())
	active := make(map[string]struct{}, len(sessions))
	for _, session := range sessions {
		active[session.ID] = struct{}{}
		if err := a.hub.Register(session); err != nil {
			zero(session.PacketKey)
			return err
		}
		zero(session.PacketKey)
	}
	a.hub.RemoveInactive(active)
	a.mu.Lock()
	for id := range a.endpoints {
		if _, ok := active[id]; !ok {
			delete(a.endpoints, id)
			delete(a.sequences, id)
			delete(a.bytes, id)
		}
	}
	a.mu.Unlock()
	return nil
}

func (a *PacketAgent) refreshSessions(ctx context.Context) {
	if err := a.RefreshOnce(ctx); err != nil {
		a.failClosed()
	}
	ticker := time.NewTicker(SessionRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := a.RefreshOnce(ctx); err != nil {
				// Fail closed if authorization state cannot be revalidated; retry on
				// the next interval after the transient store error.
				a.failClosed()
				continue
			}
			a.hub.RemoveExpired(now)
		}
	}
}

func (a *PacketAgent) failClosed() {
	a.hub.RemoveInactive(map[string]struct{}{})
	a.mu.Lock()
	a.endpoints = map[string]*net.UDPAddr{}
	a.sequences = map[string]uint64{}
	a.bytes = map[string]*byteBucket{}
	a.mu.Unlock()
}

func (a *PacketAgent) endpoint(sessionID string) *net.UDPAddr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cloneUDPAddr(a.endpoints[sessionID])
}
func (a *PacketAgent) nextSequence(sessionID string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sequences[sessionID]++
	if a.sequences[sessionID] == 0 {
		a.sequences[sessionID]++
	}
	return a.sequences[sessionID]
}
func (a *PacketAgent) allowBytes(sessionID string, size int, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	bucket := a.bytes[sessionID]
	if bucket == nil {
		bucket = &byteBucket{tokens: PerSessionByteBurst, last: now}
		a.bytes[sessionID] = bucket
	}
	bucket.tokens += now.Sub(bucket.last).Seconds() * PerSessionByteRate
	if bucket.tokens > PerSessionByteBurst {
		bucket.tokens = PerSessionByteBurst
	}
	bucket.last = now
	if bucket.tokens < float64(size) {
		return false
	}
	bucket.tokens -= float64(size)
	return true
}
func cloneUDPAddr(in *net.UDPAddr) *net.UDPAddr {
	if in == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), in.IP...), Port: in.Port, Zone: in.Zone}
}
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
