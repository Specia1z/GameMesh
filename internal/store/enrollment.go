package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	roomdomain "lanmesh/internal/domain/room"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/sessionkey"
	"net/netip"
)

var _ enrollment.Repository = (*Memory)(nil)
var _ enrollment.Repository = (*Postgres)(nil)

// ResetRelaySessions invalidates UDP keys at relay startup because in-memory
// replay state and client endpoint bindings cannot survive a process restart.
func (m *Memory) ResetRelaySessions(_ context.Context, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, session := range m.enrollmentSessions {
		for i := range session.PacketKey {
			session.PacketKey[i] = 0
		}
		delete(m.enrollmentSessions, id)
	}
	return nil
}

func (p *Postgres) ResetRelaySessions(ctx context.Context, now time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=COALESCE(closed_at,$1),packet_key=NULL WHERE closed_at IS NULL`, now)
	return err
}

func (p *Postgres) protectPacketKey(key []byte) ([]byte, error) {
	if p.packetKeys == nil {
		return nil, errors.New("relay packet key protector is not configured")
	}
	return p.packetKeys.Seal(key)
}

func (p *Postgres) openPacketKey(key []byte) ([]byte, error) {
	if p.packetKeys == nil {
		return nil, errors.New("relay packet key protector is not configured")
	}
	return p.packetKeys.Open(key)
}

func (m *Memory) PruneEnrollment(_ context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for nonce, expires := range m.consumedTickets {
		if !expires.After(now) {
			delete(m.consumedTickets, nonce)
		}
	}
	for id, session := range m.enrollmentSessions {
		user, userOK := m.users[session.UserID]
		device, deviceOK := m.devices[session.DeviceID]
		room, roomOK := m.rooms[session.RoomID]
		if !session.ExpiresAt.After(now) || !userOK || user.Status != "active" || !deviceOK || !device.Active() || !roomOK || room.Status != "open" || m.memberships[session.RoomID][session.UserID] != session.ClientIP.String() {
			for i := range session.PacketKey {
				session.PacketKey[i] = 0
			}
			delete(m.enrollmentSessions, id)
		}
	}
	return nil
}

func (m *Memory) RedeemEnrollment(_ context.Context, claims enrollment.TicketClaims, proposed enrollment.Session, now time.Time) (enrollment.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !claims.Expires.After(now) {
		return enrollment.Session{}, enrollment.ErrInvalidTicket
	}
	if expiry, seen := m.consumedTickets[claims.Nonce]; seen && expiry.After(now) {
		return enrollment.Session{}, enrollment.ErrTicketReplay
	}
	user, userOK := m.users[claims.UserID]
	device, deviceOK := m.devices[claims.DeviceID]
	room, roomOK := m.rooms[claims.RoomID]
	if !userOK || user.Status != "active" || !deviceOK || device.OwnerID != claims.UserID || !device.Active() || !roomOK || room.Status != "open" || !room.Created.Add(12*time.Hour).After(now) || m.memberships[claims.RoomID][claims.UserID] == "" {
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	if _, collision := m.enrollmentSessions[proposed.ID]; collision {
		return enrollment.Session{}, enrollment.ErrSessionActive
	}
	for nonce, expiry := range m.consumedTickets {
		if !expiry.After(now) {
			delete(m.consumedTickets, nonce)
		}
	}
	// An authorized ticket is consumed even if another session currently holds
	// the device-room slot, so a later retry cannot resurrect this bearer token.
	m.consumedTickets[claims.Nonce] = claims.Expires
	for id, active := range m.enrollmentSessions {
		if active.UserID == claims.UserID && active.RoomID == claims.RoomID {
			if active.ExpiresAt.After(now) {
				return enrollment.Session{}, enrollment.ErrSessionActive
			}
			delete(m.enrollmentSessions, id)
		}
	}
	proposed.ExpiresAt = now.Add(enrollment.SessionTTL)
	roomPrefix, err := roomdomain.ParseNetwork(room.Network)
	if err != nil {
		return enrollment.Session{}, err
	}
	var userIP string
	for memberID, memberIP := range m.memberships[claims.RoomID] {
		if memberID == claims.UserID {
			userIP = memberIP
			break
		}
	}
	addr, err := netip.ParseAddr(userIP)
	if err != nil || !addr.Is4() || !roomPrefix.Contains(addr) {
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	proposed.RoomNetwork = room.Network
	proposed.ClientIP = addr
	proposed.PacketKey = append([]byte(nil), proposed.PacketKey...)
	m.enrollmentSessions[proposed.ID] = proposed
	return proposed, nil
}

func (m *Memory) CloseEnrollment(_ context.Context, sessionID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.enrollmentSessions[sessionID]; !ok {
		return enrollment.ErrSessionNotFound
	}
	for i := range m.enrollmentSessions[sessionID].PacketKey {
		m.enrollmentSessions[sessionID].PacketKey[i] = 0
	}
	delete(m.enrollmentSessions, sessionID)
	return nil
}

func (m *Memory) ValidateEnrollment(_ context.Context, sessionID string, now time.Time) (enrollment.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.enrollmentSessions[sessionID]
	if !ok || !session.ExpiresAt.After(now) {
		for i := range session.PacketKey {
			session.PacketKey[i] = 0
		}
		delete(m.enrollmentSessions, sessionID)
		return enrollment.Session{}, enrollment.ErrSessionNotFound
	}
	user, userOK := m.users[session.UserID]
	device, deviceOK := m.devices[session.DeviceID]
	room, roomOK := m.rooms[session.RoomID]
	if !userOK || user.Status != "active" || !deviceOK || device.OwnerID != session.UserID || !device.Active() || !roomOK || room.Status != "open" || !room.Created.Add(12*time.Hour).After(now) || m.memberships[session.RoomID][session.UserID] == "" {
		for i := range session.PacketKey {
			session.PacketKey[i] = 0
		}
		delete(m.enrollmentSessions, sessionID)
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	session.PacketKey = append([]byte(nil), session.PacketKey...)
	return session, nil
}

func (m *Memory) ListActiveEnrollments(_ context.Context, now time.Time) ([]enrollment.Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var sessions []enrollment.Session
	for _, s := range m.enrollmentSessions {
		u := m.users[s.UserID]
		d, deviceOK := m.devices[s.DeviceID]
		r, roomOK := m.rooms[s.RoomID]
		ip := m.memberships[s.RoomID][s.UserID]
		if s.ExpiresAt.After(now) && u.Status == "active" && deviceOK && d.Active() && roomOK && r.Status == "open" && ip == s.ClientIP.String() {
			x := s
			x.PacketKey = append([]byte(nil), s.PacketKey...)
			sessions = append(sessions, x)
		}
	}
	return sessions, nil
}

func (p *Postgres) RedeemEnrollment(ctx context.Context, claims enrollment.TicketClaims, proposed enrollment.Session, now time.Time) (enrollment.Session, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return enrollment.Session{}, err
	}
	defer tx.Rollback(ctx)
	if !claims.Expires.After(now) {
		return enrollment.Session{}, enrollment.ErrInvalidTicket
	}

	// Lock the device/account and membership/room rows until both the JTI claim
	// and session insert commit; revocation and room-state changes serialize here.
	var userStatus string
	var deviceOwner string
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `
SELECT u.status,d.owner_id,d.revoked_at
FROM users u JOIN devices d ON d.owner_id=u.id
WHERE u.id=$1 AND d.id=$2
FOR UPDATE OF u,d`, claims.UserID, claims.DeviceID).Scan(&userStatus, &deviceOwner, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (userStatus != "active" || deviceOwner != claims.UserID || revokedAt != nil) {
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	if err != nil {
		return enrollment.Session{}, err
	}
	var ticketAlreadyRedeemed bool
	err = tx.QueryRow(ctx, `SELECT true FROM relay_enrollment_tickets WHERE jti=$1 AND expires_at>$2`, claims.Nonce, now).Scan(&ticketAlreadyRedeemed)
	if err == nil {
		return enrollment.Session{}, enrollment.ErrTicketReplay
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Session{}, err
	}
	var membership bool
	err = tx.QueryRow(ctx, `
SELECT true FROM room_memberships rm JOIN rooms r ON r.id=rm.room_id
WHERE rm.user_id=$1 AND rm.room_id=$2 AND r.status='open' AND r.expires_at>$3
FOR UPDATE OF rm,r`, claims.UserID, claims.RoomID, now).Scan(&membership)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	if err != nil {
		return enrollment.Session{}, err
	}
	var network string
	var host int
	err = tx.QueryRow(ctx, `SELECT r.virtual_network::text,m.ip_host FROM rooms r JOIN room_memberships m ON m.room_id=r.id WHERE r.id=$1 AND m.user_id=$2`, claims.RoomID, claims.UserID).Scan(&network, &host)
	if err != nil {
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	prefix, err := roomdomain.ParseNetwork(network)
	if err != nil {
		return enrollment.Session{}, err
	}
	address, err := roomdomain.HostAddress(prefix, uint8(host))
	if err != nil {
		return enrollment.Session{}, err
	}
	sealedKey, err := p.protectPacketKey(proposed.PacketKey)
	if err != nil {
		return enrollment.Session{}, err
	}
	if _, err = tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=$1 WHERE user_id=$2 AND room_id=$3 AND closed_at IS NULL AND expires_at<=$1`, now, claims.UserID, claims.RoomID); err != nil {
		return enrollment.Session{}, err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM relay_enrollment_tickets WHERE expires_at<=$1`, now); err != nil {
		return enrollment.Session{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO relay_enrollment_tickets(jti,user_id,device_id,room_id,expires_at,redeemed_at) VALUES($1,$2,$3,$4,$5,$6)`, claims.Nonce, claims.UserID, claims.DeviceID, claims.RoomID, claims.Expires, now)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return enrollment.Session{}, enrollment.ErrTicketReplay
		}
		return enrollment.Session{}, err
	}
	var active bool
	err = tx.QueryRow(ctx, `SELECT true FROM relay_enrollment_sessions WHERE user_id=$1 AND room_id=$2 AND closed_at IS NULL AND expires_at>$3 FOR UPDATE`, claims.UserID, claims.RoomID, now).Scan(&active)
	if err == nil {
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return enrollment.Session{}, commitErr
		}
		return enrollment.Session{}, enrollment.ErrSessionActive
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Session{}, err
	}
	proposed.ExpiresAt = now.Add(enrollment.SessionTTL)
	tag, err := tx.Exec(ctx, `INSERT INTO relay_enrollment_sessions(id,user_id,device_id,room_id,created_at,expires_at,packet_key) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (user_id,room_id) WHERE closed_at IS NULL DO NOTHING`, proposed.ID, proposed.UserID, proposed.DeviceID, proposed.RoomID, proposed.CreatedAt, proposed.ExpiresAt, sealedKey)
	if err != nil {
		return enrollment.Session{}, err
	}
	if tag.RowsAffected() == 0 {
		if err = tx.Commit(ctx); err != nil {
			return enrollment.Session{}, err
		}
		return enrollment.Session{}, enrollment.ErrSessionActive
	}
	if err = tx.Commit(ctx); err != nil {
		return enrollment.Session{}, err
	}
	proposed.RoomNetwork = network
	proposed.ClientIP = address
	return proposed, nil
}

func (p *Postgres) CloseEnrollment(ctx context.Context, sessionID string, now time.Time) error {
	result, err := p.pool.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=$2,packet_key=NULL WHERE id=$1 AND closed_at IS NULL`, sessionID, now)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return enrollment.ErrSessionNotFound
	}
	return nil
}

func (p *Postgres) PruneEnrollment(ctx context.Context, now time.Time) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `UPDATE relay_enrollment_sessions s SET closed_at=$1,packet_key=NULL WHERE s.closed_at IS NULL AND (
	s.expires_at<=$1 OR
	NOT EXISTS(SELECT 1 FROM users u WHERE u.id=s.user_id AND u.status='active') OR
	NOT EXISTS(SELECT 1 FROM devices d WHERE d.id=s.device_id AND d.owner_id=s.user_id AND d.revoked_at IS NULL) OR
	NOT EXISTS(SELECT 1 FROM rooms r WHERE r.id=s.room_id AND r.status='open' AND r.expires_at>$1) OR
	NOT EXISTS(SELECT 1 FROM room_memberships m WHERE m.room_id=s.room_id AND m.user_id=s.user_id))`, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM relay_enrollment_tickets WHERE expires_at<=$1`, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) ValidateEnrollment(ctx context.Context, sessionID string, now time.Time) (enrollment.Session, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return enrollment.Session{}, err
	}
	defer tx.Rollback(ctx)
	var session enrollment.Session
	var closedAt *time.Time
	var encrypted []byte
	var host int
	err = tx.QueryRow(ctx, `SELECT s.id,s.user_id,s.device_id,s.room_id,s.created_at,s.expires_at,s.closed_at,s.packet_key,r.virtual_network::text FROM relay_enrollment_sessions s JOIN rooms r ON r.id=s.room_id WHERE s.id=$1`, sessionID).
		Scan(&session.ID, &session.UserID, &session.DeviceID, &session.RoomID, &session.CreatedAt, &session.ExpiresAt, &closedAt, &encrypted, &session.RoomNetwork)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Session{}, enrollment.ErrSessionNotFound
	}
	if err != nil {
		return enrollment.Session{}, err
	}
	if closedAt != nil || !session.ExpiresAt.After(now) {
		_, err = tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=COALESCE(closed_at,$2),packet_key=NULL WHERE id=$1`, sessionID, now)
		if err != nil {
			return enrollment.Session{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return enrollment.Session{}, err
		}
		return enrollment.Session{}, enrollment.ErrSessionNotFound
	}
	// Serialize validation against account/device revocation before checking the
	// membership and session rows; redemption uses the same lock order.
	var userStatus string
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `
	SELECT u.status,d.revoked_at FROM users u JOIN devices d ON d.owner_id=u.id
WHERE u.id=$1 AND d.id=$2 FOR SHARE OF u,d`, session.UserID, session.DeviceID).Scan(&userStatus, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		userStatus = "missing"
	} else if err != nil {
		return enrollment.Session{}, err
	}
	var membership bool
	if userStatus == "active" && revokedAt == nil {
		err = tx.QueryRow(ctx, `
SELECT true,rm.ip_host FROM room_memberships rm JOIN rooms r ON r.id=rm.room_id
WHERE rm.user_id=$1 AND rm.room_id=$2 AND r.status='open' AND r.expires_at>$3
FOR SHARE OF rm,r`, session.UserID, session.RoomID, now).Scan(&membership, &host)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return enrollment.Session{}, err
		}
	}
	if userStatus != "active" || revokedAt != nil || !membership {
		_, err = tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=COALESCE(closed_at,$2),packet_key=NULL WHERE id=$1`, sessionID, now)
		if err != nil {
			return enrollment.Session{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return enrollment.Session{}, err
		}
		return enrollment.Session{}, enrollment.ErrUnauthorized
	}
	var stillOpen bool
	err = tx.QueryRow(ctx, `SELECT true FROM relay_enrollment_sessions WHERE id=$1 AND closed_at IS NULL AND expires_at>$2 FOR UPDATE`, sessionID, now).Scan(&stillOpen)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Session{}, enrollment.ErrSessionNotFound
	}
	if err != nil {
		return enrollment.Session{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return enrollment.Session{}, err
	}
	prefix, err := roomdomain.ParseNetwork(session.RoomNetwork)
	if err != nil {
		return enrollment.Session{}, err
	}
	session.ClientIP, err = roomdomain.HostAddress(prefix, uint8(host))
	if err != nil {
		return enrollment.Session{}, err
	}
	session.PacketKey, err = p.openPacketKey(encrypted)
	if err != nil {
		return enrollment.Session{}, err
	}
	return session, nil
}

func (p *Postgres) ListActiveEnrollments(ctx context.Context, now time.Time) ([]enrollment.Session, error) {
	rows, err := p.pool.Query(ctx, `SELECT s.id,s.user_id,s.device_id,s.room_id,s.created_at,s.expires_at,s.packet_key,r.virtual_network::text,m.ip_host
FROM relay_enrollment_sessions s
JOIN users u ON u.id=s.user_id AND u.status='active'
	JOIN devices d ON d.id=s.device_id AND d.owner_id=u.id AND d.revoked_at IS NULL
JOIN room_memberships m ON m.user_id=u.id AND m.room_id=s.room_id
JOIN rooms r ON r.id=s.room_id AND r.status='open' AND r.expires_at>$1
WHERE s.closed_at IS NULL AND s.expires_at>$1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []enrollment.Session
	for rows.Next() {
		var s enrollment.Session
		var encrypted []byte
		var host int
		if err = rows.Scan(&s.ID, &s.UserID, &s.DeviceID, &s.RoomID, &s.CreatedAt, &s.ExpiresAt, &encrypted, &s.RoomNetwork, &host); err != nil {
			return nil, err
		}
		prefix, e := roomdomain.ParseNetwork(s.RoomNetwork)
		if e != nil {
			return nil, e
		}
		s.ClientIP, e = roomdomain.HostAddress(prefix, uint8(host))
		if e != nil {
			return nil, e
		}
		s.PacketKey, e = p.openPacketKey(encrypted)
		if e != nil {
			return nil, e
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// OpenEnrollment opens a PostgreSQL adapter for the standalone relay enrollment
// service. It applies the same ordered, idempotent schema migrations.
func OpenEnrollment(ctx context.Context, databaseURL string) (enrollment.Repository, func(), error) {
	return nil, nil, errors.New("RELAY_PACKET_KEY_SECRET is required; use OpenEnrollmentWithPacketKey")
}

func OpenEnrollmentWithPacketKey(ctx context.Context, databaseURL, packetKeySecret string) (enrollment.Repository, func(), error) {
	if databaseURL == "" {
		return nil, nil, errors.New("DATABASE_URL is required for relay enrollment")
	}
	if packetKeySecret == "" {
		return nil, nil, errors.New("RELAY_PACKET_KEY_SECRET is required for relay enrollment")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, nil, err
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, err
	}
	p := &Postgres{pool: pool}
	if packetKeySecret != "" {
		p.packetKeys, err = sessionkey.New(packetKeySecret)
		if err != nil {
			pool.Close()
			return nil, nil, err
		}
	}
	if err = p.Migrate(ctx); err != nil {
		pool.Close()
		return nil, nil, err
	}
	return p, p.Close, nil
}
