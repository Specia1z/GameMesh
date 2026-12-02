package store

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	identitydomain "lanmesh/internal/domain/identity"
	roomdomain "lanmesh/internal/domain/room"
	identityusecase "lanmesh/internal/usecase/identity"
)

const maxRoomPeerRoster = 253

// These methods implement the identity use case's narrow consumer-owned port;
// they are intentionally not added to the catch-all Repository interface.
var _ identityusecase.DeviceRepository = (*Memory)(nil)
var _ identityusecase.DeviceRepository = (*Postgres)(nil)

func (m *Memory) RegisterDeviceIdentityKey(_ context.Context, ownerID, deviceID string, publicKey []byte) error {
	if len(publicKey) != 32 {
		return identitydomain.ErrForbidden
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	device, ok := m.devices[deviceID]
	if !ok || device.OwnerID != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	if !device.Active() {
		return identitydomain.ErrDeviceRevoked
	}
	if len(publicKey) != 32 {
		return identitydomain.ErrForbidden
	}
	if user, ok := m.users[ownerID]; !ok || user.Status != "active" {
		return identitydomain.ErrUserInactive
	}
	if len(device.IdentityPublicKey) > 0 && !bytes.Equal(device.IdentityPublicKey, publicKey) {
		return identitydomain.ErrIdentityKeyConflict
	}
	device.IdentityPublicKey = append([]byte(nil), publicKey...)
	m.devices[deviceID] = device
	return nil
}

func (m *Memory) DeviceOwner(_ context.Context, ownerID, deviceID string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	device, ok := m.devices[deviceID]
	if !ok || device.OwnerID != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	return nil
}

func (m *Memory) RoomPeers(_ context.Context, ownerID, deviceID, roomID, sessionID string, now time.Time) ([]identitydomain.RoomPeer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	user, userOK := m.users[ownerID]
	device, deviceOK := m.devices[deviceID]
	room, roomOK := m.rooms[roomID]
	if !userOK || user.Status != "active" || !deviceOK || device.OwnerID != ownerID || !device.Active() || !roomOK || room.Status != "open" || !room.Created.Add(12*time.Hour).After(now) || m.memberships[roomID][ownerID] == "" {
		return nil, identitydomain.ErrForbidden
	}
	source, ok := m.enrollmentSessions[sessionID]
	if !ok || source.UserID != ownerID || source.DeviceID != deviceID || source.RoomID != roomID || !source.ExpiresAt.After(now) || source.ClientIP.String() != m.memberships[roomID][ownerID] || len(device.IdentityPublicKey) != 32 {
		return nil, identitydomain.ErrForbidden
	}
	var peers []identitydomain.RoomPeer
	for _, session := range m.enrollmentSessions {
		if session.ID == source.ID || session.RoomID != roomID || !session.ExpiresAt.After(now) {
			continue
		}
		peerDevice, peerDeviceOK := m.devices[session.DeviceID]
		peerUser, peerUserOK := m.users[session.UserID]
		if !peerDeviceOK || !peerDevice.Active() || len(peerDevice.IdentityPublicKey) != 32 || !peerUserOK || peerUser.Status != "active" || m.memberships[roomID][session.UserID] != session.ClientIP.String() {
			continue
		}
		peers = append(peers, identitydomain.RoomPeer{SessionID: session.ID, DeviceID: session.DeviceID, ClientIP: session.ClientIP.String(), IdentityPublicKey: append([]byte(nil), peerDevice.IdentityPublicKey...)})
		if len(peers) > maxRoomPeerRoster {
			return nil, identitydomain.ErrForbidden
		}
	}
	return peers, nil
}

func (m *Memory) CloseRoomSession(_ context.Context, ownerID, deviceID, roomID, sessionID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	user, userOK := m.users[ownerID]
	device, deviceOK := m.devices[deviceID]
	room, roomOK := m.rooms[roomID]
	session, sessionOK := m.enrollmentSessions[sessionID]
	if !userOK || user.Status != "active" || !deviceOK || device.OwnerID != ownerID || !device.Active() || !roomOK || room.Status != "open" || !room.Created.Add(12*time.Hour).After(now) || !sessionOK || session.UserID != ownerID || session.DeviceID != deviceID || session.RoomID != roomID || !session.ExpiresAt.After(now) || m.memberships[roomID][ownerID] != session.ClientIP.String() {
		return identitydomain.ErrForbidden
	}
	for i := range session.PacketKey {
		session.PacketKey[i] = 0
	}
	delete(m.enrollmentSessions, sessionID)
	return nil
}

func (p *Postgres) RegisterDeviceIdentityKey(ctx context.Context, ownerID, deviceID string, publicKey []byte) error {
	if len(publicKey) != 32 {
		return identitydomain.ErrForbidden
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var owner string
	var revokedAt *time.Time
	var existing []byte
	var userStatus string
	err = tx.QueryRow(ctx, `SELECT d.owner_id,d.revoked_at,d.identity_public_key,u.status FROM devices d JOIN users u ON u.id=d.owner_id WHERE d.id=$1 FOR UPDATE OF d,u`, deviceID).Scan(&owner, &revokedAt, &existing, &userStatus)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && owner != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	if err != nil {
		return err
	}
	if revokedAt != nil {
		return identitydomain.ErrDeviceRevoked
	}
	if userStatus != "active" {
		return identitydomain.ErrUserInactive
	}
	if len(existing) > 0 && !bytes.Equal(existing, publicKey) {
		return identitydomain.ErrIdentityKeyConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE devices SET identity_public_key=$2 WHERE id=$1`, deviceID, publicKey); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) DeviceOwner(ctx context.Context, ownerID, deviceID string) error {
	var owner string
	err := p.pool.QueryRow(ctx, `SELECT owner_id FROM devices WHERE id=$1`, deviceID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && owner != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	return err
}

func (p *Postgres) RoomPeers(ctx context.Context, ownerID, deviceID, roomID, sessionID string, now time.Time) ([]identitydomain.RoomPeer, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var ownNetwork string
	var ownHost int
	err = tx.QueryRow(ctx, `SELECT r.virtual_network::text,m.ip_host FROM relay_enrollment_sessions s
JOIN users u ON u.id=s.user_id AND u.status='active'
JOIN devices d ON d.id=s.device_id AND d.owner_id=u.id AND d.revoked_at IS NULL AND octet_length(d.identity_public_key)=32
JOIN room_memberships m ON m.user_id=s.user_id AND m.room_id=s.room_id
JOIN rooms r ON r.id=s.room_id AND r.status='open' AND r.expires_at>$5
WHERE s.id=$1 AND s.user_id=$2 AND s.device_id=$3 AND s.room_id=$4 AND s.closed_at IS NULL AND s.expires_at>$5
FOR SHARE OF s,u,d,m,r`, sessionID, ownerID, deviceID, roomID, now).Scan(&ownNetwork, &ownHost)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identitydomain.ErrForbidden
	}
	if err != nil {
		return nil, err
	}
	ownPrefix, err := roomdomain.ParseNetwork(ownNetwork)
	if err != nil {
		return nil, err
	}
	ownIP, err := roomdomain.HostAddress(ownPrefix, uint8(ownHost))
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT s.id,s.device_id,m.ip_host,d.identity_public_key,r.virtual_network::text FROM relay_enrollment_sessions s
JOIN users u ON u.id=s.user_id AND u.status='active'
JOIN devices d ON d.id=s.device_id AND d.owner_id=u.id AND d.revoked_at IS NULL AND octet_length(d.identity_public_key)=32
JOIN room_memberships m ON m.user_id=s.user_id AND m.room_id=s.room_id
JOIN rooms r ON r.id=s.room_id AND r.status='open' AND r.expires_at>$2
	WHERE s.room_id=$1 AND s.closed_at IS NULL AND s.expires_at>$2 AND NOT (s.id=$3 AND m.ip_host<>$4) FOR SHARE OF s,u,d,m,r`, roomID, now, sessionID, ownHost)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var peers []identitydomain.RoomPeer
	for rows.Next() {
		var peer identitydomain.RoomPeer
		var host int
		var network string
		if err = rows.Scan(&peer.SessionID, &peer.DeviceID, &host, &peer.IdentityPublicKey, &network); err != nil {
			return nil, err
		}
		prefix, e := roomdomain.ParseNetwork(network)
		if e != nil {
			return nil, e
		}
		address, e := roomdomain.HostAddress(prefix, uint8(host))
		if e != nil {
			return nil, e
		}
		peer.ClientIP = address.String()
		if peer.SessionID == sessionID {
			if address != ownIP {
				return nil, identitydomain.ErrForbidden
			}
			continue
		}
		peers = append(peers, peer)
		if len(peers) > maxRoomPeerRoster {
			return nil, identitydomain.ErrForbidden
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return peers, nil
}

func (p *Postgres) CloseRoomSession(ctx context.Context, ownerID, deviceID, roomID, sessionID string, now time.Time) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var authorized bool
	err = tx.QueryRow(ctx, `SELECT true FROM users u JOIN devices d ON d.owner_id=u.id JOIN rooms r ON r.id=$3 AND r.status='open' AND r.expires_at>$5 JOIN room_memberships m ON m.room_id=r.id AND m.user_id=u.id JOIN relay_enrollment_sessions s ON s.user_id=u.id AND s.device_id=d.id AND s.room_id=r.id WHERE u.id=$1 AND u.status='active' AND d.id=$2 AND d.revoked_at IS NULL AND octet_length(d.identity_public_key)=32 AND s.id=$4 AND s.closed_at IS NULL AND s.expires_at>$5 FOR SHARE OF u,d,r,m,s`, ownerID, deviceID, roomID, sessionID, now).Scan(&authorized)
	if errors.Is(err, pgx.ErrNoRows) {
		return identitydomain.ErrForbidden
	}
	if err != nil {
		return err
	}
	result, err := tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=$5,packet_key=NULL WHERE id=$1 AND user_id=$2 AND device_id=$3 AND room_id=$4 AND closed_at IS NULL AND expires_at>$5`, sessionID, ownerID, deviceID, roomID, now)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return identitydomain.ErrDeviceNotFound
	}
	return tx.Commit(ctx)
}

func (m *Memory) ListDevices(_ context.Context, ownerID string) ([]identitydomain.Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	user, ok := m.users[ownerID]
	if !ok {
		return nil, identitydomain.ErrUserNotFound
	}
	if user.Status != "active" {
		return nil, identitydomain.ErrUserInactive
	}
	out := make([]identitydomain.Device, 0)
	for _, device := range m.devices {
		if device.OwnerID == ownerID {
			out = append(out, device)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) RegisterDevice(_ context.Context, ownerID, name string) (identitydomain.Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.users[ownerID]
	if !ok {
		return identitydomain.Device{}, identitydomain.ErrUserNotFound
	}
	if user.Status != "active" {
		return identitydomain.Device{}, identitydomain.ErrUserInactive
	}
	active := 0
	for _, device := range m.devices {
		if device.OwnerID == ownerID && device.Active() {
			active++
		}
	}
	if active >= identitydomain.MaxDevicesPerUser {
		return identitydomain.Device{}, identitydomain.ErrDeviceLimit
	}
	device := identitydomain.Device{ID: randomID(), OwnerID: ownerID, Name: name, CreatedAt: time.Now().UTC()}
	m.devices[device.ID] = device
	return device, nil
}

func (m *Memory) RevokeDevice(_ context.Context, ownerID, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, ok := m.devices[deviceID]
	if !ok || device.OwnerID != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	if device.RevokedAt == nil {
		now := time.Now().UTC()
		device.RevokedAt = &now
		m.devices[deviceID] = device
	}
	return nil
}

func (m *Memory) WithAuthorizedRoomDevice(_ context.Context, ownerID, deviceID, roomID string, issue func(identitydomain.Device) error) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	user, ok := m.users[ownerID]
	if !ok || user.Status != "active" {
		return identitydomain.ErrForbidden
	}
	device, ok := m.devices[deviceID]
	if !ok || device.OwnerID != ownerID {
		return identitydomain.ErrDeviceNotFound
	}
	if !device.Active() {
		return identitydomain.ErrDeviceRevoked
	}
	room, ok := m.rooms[roomID]
	if !ok || room.Status != "open" || time.Now().After(room.Created.Add(12*time.Hour)) || m.memberships[roomID][ownerID] == "" {
		return identitydomain.ErrForbidden
	}
	return issue(device)
}

func (p *Postgres) RegisterDevice(ctx context.Context, ownerID, name string) (identitydomain.Device, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return identitydomain.Device{}, err
	}
	defer tx.Rollback(ctx)
	var status string
	if err = tx.QueryRow(ctx, `SELECT status FROM users WHERE id=$1 FOR UPDATE`, ownerID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return identitydomain.Device{}, identitydomain.ErrUserNotFound
		}
		return identitydomain.Device{}, err
	}
	if status != "active" {
		return identitydomain.Device{}, identitydomain.ErrUserInactive
	}
	var active int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE owner_id=$1 AND revoked_at IS NULL`, ownerID).Scan(&active); err != nil {
		return identitydomain.Device{}, err
	}
	if active >= identitydomain.MaxDevicesPerUser {
		return identitydomain.Device{}, identitydomain.ErrDeviceLimit
	}
	var device identitydomain.Device
	if err = tx.QueryRow(ctx, `INSERT INTO devices(id,owner_id,name) VALUES($1,$2,$3) RETURNING id,owner_id,name,created_at,revoked_at`, randomID(), ownerID, name).Scan(&device.ID, &device.OwnerID, &device.Name, &device.CreatedAt, &device.RevokedAt); err != nil {
		return identitydomain.Device{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return identitydomain.Device{}, err
	}
	return device, nil
}

func (p *Postgres) ListDevices(ctx context.Context, ownerID string) ([]identitydomain.Device, error) {
	rows, err := p.pool.Query(ctx, `
SELECT d.id,d.owner_id,d.name,d.created_at,d.revoked_at
FROM devices d JOIN users u ON u.id=d.owner_id
WHERE d.owner_id=$1 AND u.status='active'
ORDER BY d.created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]identitydomain.Device, 0)
	for rows.Next() {
		var device identitydomain.Device
		if err := rows.Scan(&device.ID, &device.OwnerID, &device.Name, &device.CreatedAt, &device.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, device)
	}
	return out, rows.Err()
}

func (p *Postgres) RevokeDevice(ctx context.Context, ownerID, deviceID string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	result, err := tx.Exec(ctx, `UPDATE devices SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND owner_id=$2`, deviceID, ownerID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return identitydomain.ErrDeviceNotFound
	}
	if _, err = tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=now(),packet_key=NULL WHERE device_id=$1 AND closed_at IS NULL`, deviceID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) WithAuthorizedRoomDevice(ctx context.Context, ownerID, deviceID, roomID string, issue func(identitydomain.Device) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var device identitydomain.Device
	var userStatus string
	err = tx.QueryRow(ctx, `
SELECT d.id,d.owner_id,d.name,d.created_at,d.revoked_at
FROM devices d
JOIN users u ON u.id=d.owner_id
WHERE d.id=$2 AND d.owner_id=$1
FOR SHARE OF d,u`, ownerID, deviceID).
		Scan(&device.ID, &device.OwnerID, &device.Name, &device.CreatedAt, &device.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		var actualOwner string
		checkErr := tx.QueryRow(ctx, `SELECT owner_id FROM devices WHERE id=$1`, deviceID).Scan(&actualOwner)
		if errors.Is(checkErr, pgx.ErrNoRows) {
			return identitydomain.ErrDeviceNotFound
		}
		if checkErr != nil {
			return checkErr
		}
		return identitydomain.ErrDeviceNotFound
	}
	if err != nil {
		return err
	}
	if device.RevokedAt != nil {
		return identitydomain.ErrDeviceRevoked
	}
	if err = tx.QueryRow(ctx, `SELECT u.status FROM users u WHERE u.id=$1`, ownerID).Scan(&userStatus); err != nil {
		return err
	}
	if userStatus != "active" {
		return identitydomain.ErrForbidden
	}
	var membership bool
	err = tx.QueryRow(ctx, `SELECT true FROM room_memberships rm JOIN rooms r ON r.id=rm.room_id WHERE rm.room_id=$1 AND rm.user_id=$2 AND r.status='open' AND r.expires_at>now() FOR SHARE OF rm,r`, roomID, ownerID).Scan(&membership)
	if errors.Is(err, pgx.ErrNoRows) {
		return identitydomain.ErrForbidden
	}
	if err != nil {
		return err
	}
	if err = issue(device); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
