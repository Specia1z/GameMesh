package store

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"lanmesh/internal/config"
	identitydomain "lanmesh/internal/domain/identity"
	roomdomain "lanmesh/internal/domain/room"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/relay/sessionkey"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrFull      = errors.New("room is full")
	ErrForbidden = errors.New("forbidden")
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	Status       string    `json:"status"`
	PasswordHash string    `json:"-"`
	Joined       time.Time `json:"joined_at"`
}
type Game struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Subtitle    string `json:"subtitle"`
	Category    string `json:"category"`
	Protocol    string `json:"protocol"`
	Discovery   string `json:"discovery"`
	DefaultPort int    `json:"default_port"`
	MaxMembers  int    `json:"max_members"`
	Enabled     bool   `json:"enabled"`
}
type Relay struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Region       string  `json:"region"`
	Endpoint     string  `json:"endpoint"`
	Status       string  `json:"status"`
	CapacityMbps int     `json:"capacity_mbps"`
	Health       float64 `json:"health"`
	Latency      int     `json:"latency_ms"`
}
type Room struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	GameID   string    `json:"game_id"`
	GameName string    `json:"game_name"`
	Region   string    `json:"region"`
	RelayID  string    `json:"relay_id,omitempty"`
	HostID   string    `json:"host_id"`
	HostName string    `json:"host_name"`
	Players  int       `json:"players"`
	Capacity int       `json:"capacity"`
	Locked   bool      `json:"locked"`
	Status   string    `json:"status"`
	Network  string    `json:"virtual_network"`
	MyIP     string    `json:"my_ip,omitempty"`
	Joined   bool      `json:"joined,omitempty"`
	Created  time.Time `json:"created_at"`
}
type Stats struct {
	Users      int `json:"users"`
	Online     int `json:"online_players"`
	Rooms      int `json:"active_rooms"`
	Sessions   int `json:"today_sessions"`
	AvgLatency int `json:"avg_latency_ms"`
}
type Repository interface {
	Close()
	EnsureAdmin(context.Context, string, string, string) error
	CreateUser(context.Context, string, string, string, string) (User, error)
	UserByEmail(context.Context, string) (User, error)
	UserByID(context.Context, string) (User, error)
	Users(context.Context) ([]User, error)
	SetUserStatus(context.Context, string, string) error
	Games(context.Context, bool) ([]Game, error)
	UpsertGame(context.Context, Game) error
	Relays(context.Context) ([]Relay, error)
	UpsertRelay(context.Context, Relay) error
	Rooms(context.Context, string) ([]Room, error)
	CreateRoom(context.Context, string, string, string, string, int, string) (Room, error)
	JoinRoom(context.Context, string, string, string) (Room, error)
	Stats(context.Context) (Stats, error)
	TouchOnline(context.Context, string) error
}

func Open(ctx context.Context, cfg config.Config) (Repository, func(), error) {
	if cfg.DatabaseURL == "" {
		if cfg.Mode != "development" && cfg.Mode != "test" {
			return nil, nil, errors.New("DATABASE_URL required")
		}
		m := NewMemory()
		if err := seed(ctx, m, cfg); err != nil {
			return nil, nil, err
		}
		return m, func() { m.Close() }, nil
	}
	if cfg.RelayPacketKeySecret == "" {
		return nil, nil, errors.New("RELAY_PACKET_KEY_SECRET is required for PostgreSQL packet key storage")
	}
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("postgres ping: %w", err)
	}
	p := &Postgres{pool: pool}
	if cfg.RelayPacketKeySecret != "" {
		p.packetKeys, err = sessionkey.New(cfg.RelayPacketKeySecret)
		if err != nil {
			pool.Close()
			return nil, nil, err
		}
	}
	if err = p.Migrate(ctx); err != nil {
		pool.Close()
		return nil, nil, err
	}
	if err = seed(ctx, p, cfg); err != nil {
		pool.Close()
		return nil, nil, err
	}
	if cfg.RedisURL != "" {
		if err = p.ConnectRedis(ctx, cfg.RedisURL); err != nil {
			pool.Close()
			return nil, nil, err
		}
	}
	return p, func() { p.Close() }, nil
}

func seed(ctx context.Context, r Repository, cfg config.Config) error {
	if err := r.EnsureAdmin(ctx, cfg.AdminEmail, cfg.AdminPassword, "平台管理员"); err != nil {
		return err
	}
	for _, g := range []Game{{ID: "minecraft-java", Name: "Minecraft Java", Subtitle: "我的世界 Java 版", Category: "沙盒建造", Protocol: "tcp+udp", Discovery: "multicast", DefaultPort: 25565, MaxMembers: 12, Enabled: true}, {ID: "minecraft-bedrock", Name: "Minecraft Bedrock", Subtitle: "我的世界基岩版", Category: "沙盒建造", Protocol: "udp", Discovery: "broadcast", DefaultPort: 19132, MaxMembers: 12, Enabled: true}, {ID: "terraria", Name: "Terraria", Subtitle: "泰拉瑞亚", Category: "冒险探索", Protocol: "tcp", Discovery: "manual", DefaultPort: 7777, MaxMembers: 8, Enabled: true}, {ID: "stardew-valley", Name: "Stardew Valley", Subtitle: "星露谷物语", Category: "农场模拟", Protocol: "udp", Discovery: "broadcast", DefaultPort: 24642, MaxMembers: 8, Enabled: true}} {
		if err := r.UpsertGame(ctx, g); err != nil {
			return err
		}
	}
	if err := r.UpsertRelay(ctx, Relay{ID: "local-dev", Name: "本机开发中继", Region: "本机", Endpoint: "127.0.0.1:9900", Status: "maintenance", CapacityMbps: 100, Health: 100, Latency: 1}); err != nil {
		return err
	}
	return nil
}

type Memory struct {
	mu                 sync.RWMutex
	users              map[string]User
	email              map[string]string
	games              map[string]Game
	relays             map[string]Relay
	rooms              map[string]Room
	memberships        map[string]map[string]string
	roomPasswords      map[string]string
	devices            map[string]identitydomain.Device
	enrollmentSessions map[string]enrollment.Session
	consumedTickets    map[string]time.Time
	nextNetwork        uint32
	redis              RedisPresence
	sessions           int
}

func NewMemory() *Memory {
	return &Memory{users: map[string]User{}, email: map[string]string{}, games: map[string]Game{}, relays: map[string]Relay{}, rooms: map[string]Room{}, memberships: map[string]map[string]string{}, roomPasswords: map[string]string{}, devices: map[string]identitydomain.Device{}, enrollmentSessions: map[string]enrollment.Session{}, consumedTickets: map[string]time.Time{}, nextNetwork: 1}
}
func (m *Memory) Close() {
	if m.redis != nil {
		_ = m.redis.Close()
	}
}
func (m *Memory) EnsureAdmin(ctx context.Context, email, password, name string) error {
	m.mu.RLock()
	_, ok := m.email[strings.ToLower(email)]
	m.mu.RUnlock()
	if ok {
		return nil
	}
	hash, e := HashPassword(password)
	if e != nil {
		return e
	}
	_, e = m.CreateUser(ctx, email, name, hash, "admin")
	return e
}
func (m *Memory) CreateUser(_ context.Context, email, name, hash, role string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || name == "" || hash == "" {
		return User{}, errors.New("email, name and password required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.email[email]; ok {
		return User{}, ErrConflict
	}
	if role != "admin" {
		role = "player"
	}
	u := User{ID: randomID(), Email: email, Name: name, PasswordHash: hash, Role: role, Status: "active", Joined: time.Now()}
	m.users[u.ID] = u
	m.email[email] = u.ID
	return u, nil
}
func (m *Memory) UserByEmail(_ context.Context, email string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.email[strings.ToLower(email)]
	if !ok {
		return User{}, ErrNotFound
	}
	return m.users[id], nil
}
func (m *Memory) UserByID(_ context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}
func (m *Memory) Users(_ context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		u.PasswordHash = ""
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Joined.After(out[j].Joined) })
	return out, nil
}
func (m *Memory) SetUserStatus(_ context.Context, id, status string) error {
	if status != "active" && status != "suspended" {
		return errors.New("invalid status")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	u.Status = status
	m.users[id] = u
	return nil
}
func (m *Memory) Games(_ context.Context, enabledOnly bool) ([]Game, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Game, 0, len(m.games))
	for _, g := range m.games {
		if !enabledOnly || g.Enabled {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
func (m *Memory) UpsertGame(_ context.Context, g Game) error {
	if g.ID == "" || g.Name == "" {
		return errors.New("game id and name required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if g.MaxMembers < 2 {
		g.MaxMembers = 8
	}
	m.games[g.ID] = g
	return nil
}
func (m *Memory) Relays(_ context.Context) ([]Relay, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Relay, 0, len(m.relays))
	for _, r := range m.relays {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Region < out[j].Region })
	return out, nil
}
func (m *Memory) UpsertRelay(_ context.Context, r Relay) error {
	if r.ID == "" || r.Endpoint == "" {
		return errors.New("relay id and endpoint required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relays[r.ID] = r
	return nil
}
func (m *Memory) Rooms(_ context.Context, userID string) ([]Room, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Room, 0, len(m.rooms))
	for _, r := range m.rooms {
		if r.Status != "open" {
			continue
		}
		r.Joined = m.memberships[r.ID][userID] != ""
		r.Players = len(m.memberships[r.ID])
		if ip := m.memberships[r.ID][userID]; ip != "" {
			r.MyIP = ip
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}
func (m *Memory) CreateRoom(_ context.Context, userID, gameID, name, region string, capacity int, password string) (Room, error) {
	var passwordHash string
	if password != "" {
		var e error
		passwordHash, e = HashPassword(password)
		if e != nil {
			return Room{}, e
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	host, ok := m.users[userID]
	if !ok {
		return Room{}, ErrNotFound
	}
	game, ok := m.games[gameID]
	if !ok || !game.Enabled {
		return Room{}, ErrNotFound
	}
	if capacity < 2 || capacity > game.MaxMembers {
		return Room{}, errors.New("capacity outside game limit")
	}
	if strings.TrimSpace(name) == "" || len(name) > 80 {
		return Room{}, errors.New("invalid room name")
	}
	prefix, err := roomdomain.SubnetForOrdinal(m.nextNetwork - 1)
	if err != nil {
		return Room{}, ErrFull
	}
	m.nextNetwork++
	hostAddress, err := roomdomain.HostAddress(prefix, 1)
	if err != nil {
		return Room{}, err
	}
	r := Room{ID: randomID(), Name: name, GameID: gameID, GameName: game.Name, Region: region, HostID: userID, HostName: host.Name, Capacity: capacity, Locked: password != "", Status: "open", Network: roomdomain.NetworkString(prefix), Created: time.Now()}
	m.rooms[r.ID] = r
	m.memberships[r.ID] = map[string]string{userID: hostAddress.String()}
	if passwordHash != "" {
		m.roomPasswords[r.ID] = passwordHash
	}
	r.MyIP = m.memberships[r.ID][userID]
	r.Joined = true
	r.Players = 1
	m.sessions++
	return r, nil
}
func (m *Memory) JoinRoom(_ context.Context, userID, roomID, password string) (Room, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rooms[roomID]
	if !ok {
		return Room{}, ErrNotFound
	}
	members := m.memberships[roomID]
	if ip := members[userID]; ip != "" {
		r.MyIP = ip
		r.Joined = true
		r.Players = len(members)
		return r, nil
	}
	if r.Status != "open" || len(members) >= r.Capacity {
		return Room{}, ErrFull
	}
	if hash := m.roomPasswords[roomID]; hash != "" && !CheckPassword(hash, password) {
		return Room{}, ErrForbidden
	}
	prefix, err := roomdomain.ParseNetwork(r.Network)
	if err != nil {
		return Room{}, err
	}
	used := make([]uint8, 0, len(members))
	for _, ip := range members {
		hostID, hostErr := roomdomain.HostIDFromAddress(prefix, ip)
		if hostErr != nil {
			return Room{}, hostErr
		}
		used = append(used, hostID)
	}
	hostID, err := roomdomain.NextMemberHost(used)
	if err != nil {
		return Room{}, ErrFull
	}
	address, err := roomdomain.HostAddress(prefix, hostID)
	if err != nil {
		return Room{}, err
	}
	ip := address.String()
	members[userID] = ip
	r.Players = len(members)
	r.MyIP = ip
	r.Joined = true
	return r, nil
}
func (m *Memory) Stats(_ context.Context) (Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	online := 0
	if m.redis != nil {
		online = m.redis.Count()
	}
	return Stats{Users: len(m.users), Online: online, Rooms: len(m.rooms), Sessions: m.sessions, AvgLatency: 32}, nil
}
func (m *Memory) TouchOnline(_ context.Context, userID string) error {
	m.mu.Lock()
	if m.redis == nil {
		m.redis = NewMemoryPresence()
	}
	presence := m.redis.(*memoryPresence)
	m.mu.Unlock()
	presence.TouchUser(userID)
	return nil
}

type Postgres struct {
	pool       *pgxpool.Pool
	redis      RedisPresence
	packetKeys *sessionkey.Protector
}

//go:embed migrations/001_init.sql
var migrationSQL string

//go:embed migrations/002_devices.sql
var deviceMigrationSQL string

//go:embed migrations/003_enrollment.sql
var enrollmentMigrationSQL string

//go:embed migrations/004_packet_sessions.sql
var packetSessionsMigrationSQL string

//go:embed migrations/005_device_identity_keys.sql
var deviceIdentityKeysMigrationSQL string

func (p *Postgres) Close() {
	if p.redis != nil {
		_ = p.redis.Close()
	}
	p.pool.Close()
}
func (p *Postgres) Migrate(ctx context.Context) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()
	if _, err = conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('lanmesh:schema-migrations')::bigint)`); err != nil {
		return fmt.Errorf("lock schema migrations: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock(hashtext('lanmesh:schema-migrations')::bigint)`)
	}()
	for migrationIndex, migration := range []string{migrationSQL, deviceMigrationSQL, enrollmentMigrationSQL, packetSessionsMigrationSQL, deviceIdentityKeysMigrationSQL} {
		for _, statement := range strings.Split(migration, ";") {
			statement = strings.TrimSpace(statement)
			if statement == "" {
				continue
			}
			if _, err := conn.Exec(ctx, statement); err != nil {
				return fmt.Errorf("migration %03d statement failed: %w", migrationIndex+1, err)
			}
		}
	}
	return nil
}
func (p *Postgres) ConnectRedis(ctx context.Context, url string) error {
	r, e := NewRedisPresence(ctx, url)
	if e != nil {
		return e
	}
	p.redis = r
	return nil
}
func (p *Postgres) EnsureAdmin(ctx context.Context, email, password, name string) error {
	hash, e := HashPassword(password)
	if e != nil {
		return e
	}
	_, e = p.pool.Exec(ctx, `INSERT INTO users(email,display_name,password_hash,role) VALUES($1,$2,$3,'admin') ON CONFLICT(email) DO NOTHING`, strings.ToLower(email), name, hash)
	return e
}
func (p *Postgres) CreateUser(ctx context.Context, email, name, hash, role string) (User, error) {
	if role != "admin" {
		role = "player"
	}
	var u User
	e := p.pool.QueryRow(ctx, `INSERT INTO users(email,display_name,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,email,display_name,role,status,created_at`, strings.ToLower(email), name, hash, role).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.Joined)
	if e != nil {
		if strings.Contains(e.Error(), "unique") {
			return u, ErrConflict
		}
		return u, e
	}
	return u, nil
}
func (p *Postgres) UserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	e := p.pool.QueryRow(ctx, `SELECT id,email,display_name,password_hash,role,status,created_at FROM users WHERE email=$1`, strings.ToLower(email)).Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.Status, &u.Joined)
	if errors.Is(e, pgx.ErrNoRows) {
		e = ErrNotFound
	}
	return u, e
}
func (p *Postgres) UserByID(ctx context.Context, id string) (User, error) {
	var u User
	e := p.pool.QueryRow(ctx, `SELECT id,email,display_name,role,status,created_at FROM users WHERE id=$1`, id).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.Joined)
	if errors.Is(e, pgx.ErrNoRows) {
		e = ErrNotFound
	}
	return u, e
}
func (p *Postgres) Users(ctx context.Context) ([]User, error) {
	rows, e := p.pool.Query(ctx, `SELECT id,email,display_name,role,status,created_at FROM users ORDER BY created_at DESC LIMIT 500`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if e = rows.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.Joined); e != nil {
			return nil, e
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (p *Postgres) SetUserStatus(ctx context.Context, id, status string) error {
	if status != "active" && status != "suspended" {
		return errors.New("invalid status")
	}
	tx, e := p.pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, `UPDATE users SET status=$2 WHERE id=$1`, id, status)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if status != "active" {
		if _, e = tx.Exec(ctx, `UPDATE relay_enrollment_sessions SET closed_at=now(),packet_key=NULL WHERE user_id=$1 AND closed_at IS NULL`, id); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
func (p *Postgres) Games(ctx context.Context, enabled bool) ([]Game, error) {
	q := `SELECT id,name,subtitle,category,protocol,discovery,default_port,max_members,enabled FROM games`
	if enabled {
		q += ` WHERE enabled`
	}
	q += ` ORDER BY name`
	rows, e := p.pool.Query(ctx, q)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Game{}
	for rows.Next() {
		var g Game
		if e = rows.Scan(&g.ID, &g.Name, &g.Subtitle, &g.Category, &g.Protocol, &g.Discovery, &g.DefaultPort, &g.MaxMembers, &g.Enabled); e != nil {
			return nil, e
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
func (p *Postgres) UpsertGame(ctx context.Context, g Game) error {
	_, e := p.pool.Exec(ctx, `INSERT INTO games(id,name,subtitle,category,protocol,discovery,default_port,max_members,enabled) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET name=excluded.name,subtitle=excluded.subtitle,category=excluded.category,protocol=excluded.protocol,discovery=excluded.discovery,default_port=excluded.default_port,max_members=excluded.max_members,enabled=excluded.enabled`, g.ID, g.Name, g.Subtitle, g.Category, g.Protocol, g.Discovery, g.DefaultPort, g.MaxMembers, g.Enabled)
	return e
}
func (p *Postgres) Relays(ctx context.Context) ([]Relay, error) {
	rows, e := p.pool.Query(ctx, `SELECT id,name,region,endpoint,status,capacity_mbps,health::float8,latency_ms FROM relay_lines ORDER BY region,name`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Relay{}
	for rows.Next() {
		var r Relay
		if e = rows.Scan(&r.ID, &r.Name, &r.Region, &r.Endpoint, &r.Status, &r.CapacityMbps, &r.Health, &r.Latency); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (p *Postgres) UpsertRelay(ctx context.Context, r Relay) error {
	_, e := p.pool.Exec(ctx, `INSERT INTO relay_lines(id,name,region,endpoint,status,capacity_mbps,health,latency_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(id) DO UPDATE SET name=excluded.name,region=excluded.region,endpoint=excluded.endpoint,status=excluded.status,capacity_mbps=excluded.capacity_mbps,health=excluded.health,latency_ms=excluded.latency_ms`, r.ID, r.Name, r.Region, r.Endpoint, r.Status, r.CapacityMbps, r.Health, r.Latency)
	return e
}
func (p *Postgres) Rooms(ctx context.Context, userID string) ([]Room, error) {
	rows, e := p.pool.Query(ctx, `SELECT r.id,r.name,r.game_id,g.name,r.region,coalesce(r.relay_id,''),r.creator_id,u.display_name,(SELECT count(*) FROM room_memberships m WHERE m.room_id=r.id),r.capacity,r.password_hash IS NOT NULL,r.status,r.virtual_network::text,coalesce((SELECT m.ip_host FROM room_memberships m WHERE m.room_id=r.id AND m.user_id=$1),0),EXISTS(SELECT 1 FROM room_memberships m WHERE m.room_id=r.id AND m.user_id=$1),r.created_at FROM rooms r JOIN games g ON g.id=r.game_id JOIN users u ON u.id=r.creator_id WHERE r.status='open' AND r.expires_at>now() ORDER BY r.created_at DESC LIMIT 200`, userID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Room{}
	for rows.Next() {
		var r Room
		var host int
		if e = rows.Scan(&r.ID, &r.Name, &r.GameID, &r.GameName, &r.Region, &r.RelayID, &r.HostID, &r.HostName, &r.Players, &r.Capacity, &r.Locked, &r.Status, &r.Network, &host, &r.Joined, &r.Created); e != nil {
			return nil, e
		}
		if host > 0 {
			prefix, parseErr := roomdomain.ParseNetwork(r.Network)
			if parseErr == nil && host <= 255 {
				if addr, addrErr := roomdomain.HostAddress(prefix, uint8(host)); addrErr == nil {
					r.MyIP = addr.String()
				}
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (p *Postgres) CreateRoom(ctx context.Context, userID, gameID, name, region string, capacity int, password string) (Room, error) {
	tx, e := p.pool.Begin(ctx)
	if e != nil {
		return Room{}, e
	}
	defer tx.Rollback(ctx)
	var hostName string
	if e = tx.QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userID).Scan(&hostName); e != nil {
		return Room{}, e
	}
	var max int
	var gameName string
	e = tx.QueryRow(ctx, `SELECT max_members,name FROM games WHERE id=$1 AND enabled`, gameID).Scan(&max, &gameName)
	if errors.Is(e, pgx.ErrNoRows) {
		return Room{}, ErrNotFound
	}
	if e != nil {
		return Room{}, e
	}
	if capacity < 2 || capacity > max || len(name) == 0 || len(name) > 80 {
		return Room{}, errors.New("invalid room parameters")
	}
	var seq uint32
	e = tx.QueryRow(ctx, `SELECT nextval('room_network_seq')`).Scan(&seq)
	if e != nil {
		return Room{}, e
	}
	prefix, allocationErr := roomdomain.SubnetForOrdinal(seq - 1)
	if allocationErr != nil {
		return Room{}, ErrFull
	}
	network := roomdomain.NetworkString(prefix)
	var relayID *string
	var relayValue string
	relayErr := tx.QueryRow(ctx, `SELECT id FROM relay_lines WHERE region=$1 AND status='active' ORDER BY latency_ms LIMIT 1`, region).Scan(&relayValue)
	if relayErr != nil && !errors.Is(relayErr, pgx.ErrNoRows) {
		return Room{}, relayErr
	}
	if relayErr == nil {
		relayID = &relayValue
	}
	var hash any
	if password != "" {
		h, hashErr := HashPassword(password)
		if hashErr != nil {
			return Room{}, hashErr
		}
		hash = h
	}
	var r Room
	e = tx.QueryRow(ctx, `INSERT INTO rooms(name,game_id,region,relay_id,creator_id,virtual_network,capacity,password_hash) VALUES($1,$2,$3,$4,$5,$6::cidr,$7,$8) RETURNING id,created_at`, name, gameID, region, relayID, userID, network, capacity, hash).Scan(&r.ID, &r.Created)
	if e != nil {
		return Room{}, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO room_memberships(room_id,user_id,ip_host,role) VALUES($1,$2,1,'host')`, r.ID, userID)
	if e != nil {
		return Room{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return Room{}, e
	}
	hostAddress, addressErr := roomdomain.HostAddress(prefix, 1)
	if addressErr != nil {
		return Room{}, addressErr
	}
	ip := hostAddress.String()
	return Room{ID: r.ID, Name: name, GameID: gameID, GameName: gameName, Region: region, RelayID: ptrString(relayID), HostID: userID, HostName: hostName, Capacity: capacity, Players: 1, Locked: password != "", Status: "open", Network: network, MyIP: ip, Joined: true, Created: r.Created}, nil
}
func (p *Postgres) JoinRoom(ctx context.Context, userID, roomID, password string) (Room, error) {
	tx, e := p.pool.Begin(ctx)
	if e != nil {
		return Room{}, e
	}
	defer tx.Rollback(ctx)
	var r Room
	var passwordHash *string
	e = tx.QueryRow(ctx, `SELECT r.id,r.name,r.game_id,g.name,r.region,coalesce(r.relay_id,''),r.creator_id,u.display_name,r.capacity,r.password_hash,r.status,r.virtual_network::text,r.created_at FROM rooms r JOIN games g ON g.id=r.game_id JOIN users u ON u.id=r.creator_id WHERE r.id=$1 FOR UPDATE OF r`, roomID).Scan(&r.ID, &r.Name, &r.GameID, &r.GameName, &r.Region, &r.RelayID, &r.HostID, &r.HostName, &r.Capacity, &passwordHash, &r.Status, &r.Network, &r.Created)
	if errors.Is(e, pgx.ErrNoRows) {
		return Room{}, ErrNotFound
	}
	if e != nil {
		return Room{}, e
	}
	if r.Status != "open" {
		return Room{}, ErrFull
	}
	if passwordHash != nil {
		if !CheckPassword(*passwordHash, password) {
			return Room{}, ErrForbidden
		}
	}
	var existing int
	e = tx.QueryRow(ctx, `SELECT ip_host FROM room_memberships WHERE room_id=$1 AND user_id=$2`, roomID, userID).Scan(&existing)
	if e == nil {
		r.Joined = true
		var count int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM room_memberships WHERE room_id=$1`, roomID).Scan(&count)
		r.Players = count
		prefix, parseErr := roomdomain.ParseNetwork(r.Network)
		if parseErr != nil || existing > 255 {
			return Room{}, roomdomain.ErrInvalidRoomPrefix
		}
		address, addressErr := roomdomain.HostAddress(prefix, uint8(existing))
		if addressErr != nil {
			return Room{}, addressErr
		}
		r.MyIP = address.String()
		_ = tx.Commit(ctx)
		return r, nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return Room{}, e
	}
	var count int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM room_memberships WHERE room_id=$1`, roomID).Scan(&count)
	if count >= r.Capacity {
		return Room{}, ErrFull
	}
	rows, e := tx.Query(ctx, `SELECT ip_host FROM room_memberships WHERE room_id=$1`, roomID)
	if e != nil {
		return Room{}, e
	}
	used := make([]uint8, 0, count)
	for rows.Next() {
		var host int16
		if e = rows.Scan(&host); e != nil {
			rows.Close()
			return Room{}, e
		}
		if host >= 0 && host <= 255 {
			used = append(used, uint8(host))
		}
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return Room{}, e
	}
	rows.Close()
	hostID, allocErr := roomdomain.NextMemberHost(used)
	if allocErr != nil {
		return Room{}, ErrFull
	}
	_, e = tx.Exec(ctx, `INSERT INTO room_memberships(room_id,user_id,ip_host,role) VALUES($1,$2,$3,'member')`, roomID, userID, int(hostID))
	if e != nil {
		return Room{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return Room{}, e
	}
	r.Players = count + 1
	prefix, parseErr := roomdomain.ParseNetwork(r.Network)
	if parseErr != nil {
		return Room{}, roomdomain.ErrInvalidRoomPrefix
	}
	address, addressErr := roomdomain.HostAddress(prefix, hostID)
	if addressErr != nil {
		return Room{}, addressErr
	}
	r.MyIP = address.String()
	r.Joined = true
	r.Locked = passwordHash != nil
	return r, nil
}
func (p *Postgres) Stats(ctx context.Context) (Stats, error) {
	var s Stats
	e := p.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM rooms WHERE status='open'),(SELECT count(*) FROM rooms WHERE created_at >= date_trunc('day',now())),32`).Scan(&s.Users, &s.Rooms, &s.Sessions, &s.AvgLatency)
	if e != nil {
		return s, e
	}
	if p.redis != nil {
		s.Online = p.redis.Count()
	}
	return s, nil
}
func (p *Postgres) TouchOnline(ctx context.Context, userID string) error {
	if p.redis == nil {
		return nil
	}
	return p.redis.Touch(ctx, userID, "client", 90*time.Second)
}
func ptrString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
