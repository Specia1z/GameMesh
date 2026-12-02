// Package sessionhub owns the in-memory, bounded relay-session table and
// sequence replay state. Persistent enrollment authorization remains in the
// enrollment repository; packet data never enters PostgreSQL.
package sessionhub

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"lanmesh/internal/protocol/relayframe"
	"lanmesh/internal/relay/enrollment"
)

const MaxSessions = 10000

var (
	ErrSessionMissing = errors.New("relay session unavailable")
	ErrSessionRevoked = errors.New("relay session revoked or expired")
	ErrSessionLimit   = errors.New("relay session capacity reached")
	ErrReplay         = errors.New("relay sequence replayed")
	ErrSourceAddress  = errors.New("relay source address mismatch")
	ErrDestination    = errors.New("relay destination unavailable")
	ErrRateLimit      = errors.New("relay packet rate limit exceeded")
)

const (
	MaxPacketsPerSecond = 200
	MaxBurstPackets     = 400
	MaxBytesPerSecond   = 2 * 1024 * 1024
	MaxBurstBytes       = 4 * 1024 * 1024
	MaxPeersPerDatagram = 32
)

type sessionRecord struct {
	session       enrollment.Session
	replay        relayframe.ReplayWindow
	tokens        float64
	lastRefill    time.Time
	byteTokens    float64
	byteRefill    time.Time
	outTokens     float64
	outRefill     time.Time
	outByteTokens float64
	outByteRefill time.Time
}

type Hub struct {
	mu       sync.RWMutex
	sessions map[string]*sessionRecord
}

func New() *Hub { return &Hub{sessions: make(map[string]*sessionRecord)} }

func (h *Hub) Register(session enrollment.Session) error {
	if session.ID == "" || session.UserID == "" || session.RoomID == "" || !session.ClientIP.Is4() || len(session.PacketKey) != 32 || !session.ExpiresAt.After(time.Now()) {
		return ErrSessionMissing
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.sessions[session.ID]; exists {
		current := h.sessions[session.ID].session
		if current.UserID != session.UserID || current.DeviceID != session.DeviceID || current.RoomID != session.RoomID {
			return ErrSessionMissing
		}
		h.sessions[session.ID].session.ExpiresAt = session.ExpiresAt
		h.sessions[session.ID].session.ClientIP = session.ClientIP
		h.sessions[session.ID].session.RoomNetwork = session.RoomNetwork
		if !sameKey(h.sessions[session.ID].session.PacketKey, session.PacketKey) {
			for i := range h.sessions[session.ID].session.PacketKey {
				h.sessions[session.ID].session.PacketKey[i] = 0
			}
			h.sessions[session.ID].session.PacketKey = append([]byte(nil), session.PacketKey...)
			h.sessions[session.ID].replay = relayframe.ReplayWindow{}
		}
		return nil
	}
	if len(h.sessions) >= MaxSessions {
		return ErrSessionLimit
	}
	copyOfSession := session
	copyOfSession.PacketKey = append([]byte(nil), session.PacketKey...)
	now := time.Now()
	h.sessions[session.ID] = &sessionRecord{session: copyOfSession, tokens: MaxBurstPackets, lastRefill: now, byteTokens: MaxBurstBytes, byteRefill: now, outTokens: MaxBurstPackets, outRefill: now, outByteTokens: MaxBurstBytes, outByteRefill: now}
	return nil
}

func sameKey(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (h *Hub) RemoveInactive(active map[string]struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, record := range h.sessions {
		if _, ok := active[id]; !ok {
			for i := range record.session.PacketKey {
				record.session.PacketKey[i] = 0
			}
			delete(h.sessions, id)
		}
	}
}

func (h *Hub) Key(sessionID string, now time.Time) ([]byte, enrollment.Session, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	record, ok := h.sessions[sessionID]
	if !ok {
		return nil, enrollment.Session{}, ErrSessionMissing
	}
	if !record.session.ExpiresAt.After(now) {
		return nil, enrollment.Session{}, ErrSessionRevoked
	}
	key := append([]byte(nil), record.session.PacketKey...)
	session := record.session
	session.PacketKey = append([]byte(nil), record.session.PacketKey...)
	return key, session, nil
}

func (h *Hub) Accept(frame relayframe.Frame, now time.Time) error {
	h.mu.RLock()
	record, ok := h.sessions[frame.SessionID]
	if !ok {
		h.mu.RUnlock()
		return ErrSessionMissing
	}
	if !record.session.ExpiresAt.After(now) {
		h.mu.RUnlock()
		h.Remove(frame.SessionID)
		return ErrSessionRevoked
	}
	if frame.Source != record.session.ClientIP {
		h.mu.RUnlock()
		return ErrSourceAddress
	}
	if frame.OriginSessionID != frame.SessionID {
		h.mu.RUnlock()
		return ErrSourceAddress
	}
	h.mu.RUnlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	current, ok := h.sessions[frame.SessionID]
	if !ok || !current.session.ExpiresAt.After(now) {
		return ErrSessionRevoked
	}
	if current.session.ClientIP != frame.Source {
		return ErrSourceAddress
	}
	if !refill(current, now) {
		return ErrRateLimit
	}
	if !current.replay.Accept(frame.Sequence) {
		return ErrReplay
	}
	return nil
}

func (h *Hub) Destinations(source enrollment.Session, dest netip.Addr, now time.Time) ([]enrollment.Session, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !source.ExpiresAt.After(now) {
		return nil, ErrSessionRevoked
	}
	current, ok := h.sessions[source.ID]
	if !ok || !current.session.ExpiresAt.After(now) || current.session.UserID != source.UserID || current.session.RoomID != source.RoomID || current.session.ClientIP != source.ClientIP {
		return nil, ErrSessionRevoked
	}
	var out []enrollment.Session
	for _, record := range h.sessions {
		target := record.session
		if target.ID == source.ID || target.RoomID != source.RoomID || target.ClientIP != dest || !target.ExpiresAt.After(now) {
			continue
		}
		copyOfSession := target
		copyOfSession.PacketKey = append([]byte(nil), target.PacketKey...)
		out = append(out, copyOfSession)
		if len(out) > MaxPeersPerDatagram {
			return nil, ErrDestination
		}
	}
	if len(out) == 0 {
		return nil, ErrDestination
	}
	return out, nil
}

func refill(record *sessionRecord, now time.Time) bool {
	elapsed := now.Sub(record.lastRefill).Seconds()
	if elapsed > 0 {
		record.tokens += elapsed * MaxPacketsPerSecond
		if record.tokens > MaxBurstPackets {
			record.tokens = MaxBurstPackets
		}
		record.lastRefill = now
	}
	if record.tokens < 1 {
		return false
	}
	record.tokens--
	return true
}

func (h *Hub) AllowForward(sessionID string, bytes int, now time.Time) bool {
	if bytes <= 0 {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	record, ok := h.sessions[sessionID]
	if !ok || !record.session.ExpiresAt.After(now) {
		return false
	}
	packetElapsed := now.Sub(record.outRefill).Seconds()
	if packetElapsed > 0 {
		record.outTokens += packetElapsed * MaxPacketsPerSecond
		if record.outTokens > MaxBurstPackets {
			record.outTokens = MaxBurstPackets
		}
		record.outRefill = now
	}
	byteElapsed := now.Sub(record.outByteRefill).Seconds()
	if byteElapsed > 0 {
		record.outByteTokens += byteElapsed * MaxBytesPerSecond
		if record.outByteTokens > MaxBurstBytes {
			record.outByteTokens = MaxBurstBytes
		}
		record.outByteRefill = now
	}
	if record.outTokens < 1 || record.outByteTokens < float64(bytes) {
		return false
	}
	record.outTokens--
	record.outByteTokens -= float64(bytes)
	return true
}

func (h *Hub) Remove(sessionID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if record, ok := h.sessions[sessionID]; ok {
		for i := range record.session.PacketKey {
			record.session.PacketKey[i] = 0
		}
		delete(h.sessions, sessionID)
	}
}

func (h *Hub) RemoveExpired(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, record := range h.sessions {
		if !record.session.ExpiresAt.After(now) {
			for i := range record.session.PacketKey {
				record.session.PacketKey[i] = 0
			}
			delete(h.sessions, id)
		}
	}
}
