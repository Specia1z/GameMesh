package app

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"lanmesh/internal/config"
	"lanmesh/internal/control/devicehttp"
	"lanmesh/internal/security/agentticket"
	"lanmesh/internal/store"
	identityusecase "lanmesh/internal/usecase/identity"
)

type API struct {
	cfg     config.Config
	repo    store.Repository
	devices *devicehttp.Handler
	mux     *http.ServeMux
}
type claims struct {
	Role  string `json:"role"`
	Email string `json:"email"`
	jwt.RegisteredClaims
}
type ctxKey int

const userKey ctxKey = 1

type principal struct{ ID, Email, Name, Role string }

var emailRE = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func New(cfg config.Config, repo store.Repository, deviceService *identityusecase.Service) *API {
	a := &API{cfg: cfg, repo: repo, devices: devicehttp.New(deviceService), mux: http.NewServeMux()}
	a.routes()
	return a
}
func (a *API) Handler() http.Handler { return a.recover(a.cors(a.security(a.mux))) }
func (a *API) routes() {
	a.mux.HandleFunc("GET /healthz", a.health)
	a.mux.HandleFunc("GET /api/v1/agent-ticket-key", a.agentTicketPublicKey)
	a.mux.HandleFunc("POST /api/v1/auth/register", a.register)
	a.mux.HandleFunc("POST /api/v1/auth/login", a.login)
	a.mux.Handle("GET /api/v1/dashboard", a.auth(http.HandlerFunc(a.dashboard)))
	a.mux.Handle("GET /api/v1/admin/overview", a.admin(http.HandlerFunc(a.adminOverview)))
	a.mux.Handle("GET /api/v1/admin/users", a.admin(http.HandlerFunc(a.adminUsers)))
	a.mux.Handle("PATCH /api/v1/admin/users/{userID}", a.admin(http.HandlerFunc(a.adminSetUserStatus)))
	a.mux.Handle("POST /api/v1/admin/games", a.admin(http.HandlerFunc(a.adminUpsertGame)))
	a.mux.Handle("PUT /api/v1/admin/games/{gameID}", a.admin(http.HandlerFunc(a.adminUpsertGame)))
	a.mux.Handle("POST /api/v1/admin/relays", a.admin(http.HandlerFunc(a.adminUpsertRelay)))
	a.mux.Handle("PUT /api/v1/admin/relays/{relayID}", a.admin(http.HandlerFunc(a.adminUpsertRelay)))
	a.mux.Handle("POST /api/v1/rooms", a.auth(http.HandlerFunc(a.createRoom)))
	a.mux.Handle("POST /api/v1/rooms/{roomID}/join", a.auth(http.HandlerFunc(a.joinRoom)))
	a.mux.Handle("POST /api/v1/rooms/{roomID}/leave", a.auth(http.HandlerFunc(a.leaveRoom)))
	a.mux.Handle("GET /api/v1/devices", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.List(w, r, who(r).ID) })))
	a.mux.Handle("POST /api/v1/devices", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.Register(w, r, who(r).ID) })))
	a.mux.Handle("DELETE /api/v1/devices/{deviceID}", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.Revoke(w, r, who(r).ID) })))
	a.mux.Handle("PUT /api/v1/devices/{deviceID}/identity-key", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.RegisterIdentityKey(w, r, who(r).ID) })))
	a.mux.Handle("POST /api/v1/rooms/{roomID}/tickets", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.IssueRoomTicket(w, r, who(r).ID) })))
	a.mux.Handle("GET /api/v1/rooms/{roomID}/peers", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.ListRoomPeers(w, r, who(r).ID) })))
	a.mux.Handle("DELETE /api/v1/rooms/{roomID}/sessions/{sessionID}", a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.devices.CloseRoomSession(w, r, who(r).ID) })))
	a.mux.Handle("POST /api/v1/client/heartbeat", a.auth(http.HandlerFunc(a.clientHeartbeat)))
	a.mux.Handle("GET /api/v1/client/network", a.auth(http.HandlerFunc(a.clientNetworkStatus)))
}
func (a *API) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok", "service": "lanmesh-control-plane", "data_plane": "not_configured", "time": time.Now().UTC()})
}

// agentTicketPublicKey exposes only the verifier key, never the signing key.
func (a *API) agentTicketPublicKey(w http.ResponseWriter, _ *http.Request) {
	issuer, err := agentticket.New(a.cfg.AgentTicketSecret)
	if err != nil {
		fail(w, 503, "ticket_key_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, 200, map[string]string{
		"algorithm":  "EdDSA",
		"issuer":     agentticket.Issuer,
		"audience":   agentticket.Audience,
		"public_key": base64.RawURLEncoding.EncodeToString(issuer.PublicKey()),
	})
}
func (a *API) register(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.AllowRegistration {
		fail(w, 403, "registration_disabled")
		return
	}
	var in struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if decode(r, &in) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Name = strings.TrimSpace(in.Name)
	if !emailRE.MatchString(in.Email) || len(in.Name) < 2 || len(in.Name) > 48 || len(in.Password) < 10 || len(in.Password) > 128 {
		fail(w, 400, "invalid_registration", "email/name/password do not meet requirements")
		return
	}
	hash, e := store.HashPassword(in.Password)
	if e != nil {
		fail(w, 500, "password_hash_failed")
		return
	}
	u, e := a.repo.CreateUser(r.Context(), in.Email, in.Name, hash, "player")
	if e != nil {
		if errors.Is(e, store.ErrConflict) {
			fail(w, 409, "email_exists")
			return
		}
		slog.Error("register", "error", e)
		fail(w, 500, "registration_failed")
		return
	}
	a.issueToken(w, r, u)
}
func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if decode(r, &in) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	u, e := a.repo.UserByEmail(r.Context(), in.Email)
	if e != nil || !store.CheckPassword(u.PasswordHash, in.Password) || u.Status != "active" {
		fail(w, 401, "invalid_credentials")
		return
	}
	a.issueToken(w, r, u)
}
func (a *API) issueToken(w http.ResponseWriter, r *http.Request, u store.User) {
	now := time.Now()
	c := claims{Role: u.Role, Email: u.Email, RegisteredClaims: jwt.RegisteredClaims{Subject: u.ID, Issuer: a.cfg.JWTIssuer, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(12 * time.Hour))}}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	token, e := t.SignedString([]byte(a.cfg.JWTSecret))
	if e != nil {
		fail(w, 500, "token_issue_failed")
		return
	}
	writeJSON(w, 200, map[string]any{"token": token, "user": map[string]any{"id": u.ID, "name": u.Name, "email": u.Email, "role": u.Role}})
}
func (a *API) dashboard(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	games, e := a.repo.Games(r.Context(), true)
	if e != nil {
		serverError(w, e)
		return
	}
	rooms, e := a.repo.Rooms(r.Context(), p.ID)
	if e != nil {
		serverError(w, e)
		return
	}
	stats, e := a.repo.Stats(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	relays, e := a.repo.Relays(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	out := make([]map[string]any, 0, len(games))
	for _, g := range games {
		out = append(out, map[string]any{"id": g.ID, "name": g.Name, "subtitle": g.Subtitle, "category": g.Category, "players": 0, "color": gameColor(g.ID), "initials": gameInitials(g.Name), "online": g.Enabled, "protocol": g.Protocol, "discovery": g.Discovery, "default_port": g.DefaultPort, "max_members": g.MaxMembers})
	}
	roomOut := make([]map[string]any, 0, len(rooms))
	for _, room := range rooms {
		roomOut = append(roomOut, roomDTO(room))
	}
	activeRelays := 0
	for _, relay := range relays {
		if relay.Status == "active" {
			activeRelays++
		}
	}
	var relayHealth any
	if len(relays) > 0 {
		relayHealth = 100 * float64(activeRelays) / float64(len(relays))
	}
	writeJSON(w, 200, map[string]any{"games": out, "rooms": roomOut, "relays": relays, "onlinePlayers": stats.Online, "relayHealth": relayHealth, "network": map[string]any{"mode": "control-plane-only", "virtual_adapter": "not_installed"}})
}
func (a *API) adminOverview(w http.ResponseWriter, r *http.Request) {
	users, e := a.repo.Users(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	games, e := a.repo.Games(r.Context(), false)
	if e != nil {
		serverError(w, e)
		return
	}
	relays, e := a.repo.Relays(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	stats, e := a.repo.Stats(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users, "games": games, "relays": relays, "metrics": map[string]any{"todaySessions": stats.Sessions, "activeRooms": stats.Rooms, "avgLatency": stats.AvgLatency, "uptime": "—", "users": stats.Users, "onlinePlayers": stats.Online}, "data_plane": "not_configured"})
}
func (a *API) adminUsers(w http.ResponseWriter, r *http.Request) {
	users, e := a.repo.Users(r.Context())
	if e != nil {
		serverError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}
func (a *API) adminSetUserStatus(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Status string `json:"status"`
	}
	if decode(r, &in) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	if in.Status != "active" && in.Status != "suspended" {
		fail(w, 400, "invalid_status")
		return
	}
	if r.PathValue("userID") == who(r).ID && in.Status != "active" {
		fail(w, 400, "cannot_suspend_self")
		return
	}
	if e := a.repo.SetUserStatus(r.Context(), r.PathValue("userID"), in.Status); e != nil {
		if errors.Is(e, store.ErrNotFound) {
			fail(w, 404, "user_not_found")
		} else {
			serverError(w, e)
		}
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": in.Status})
}
func (a *API) adminUpsertGame(w http.ResponseWriter, r *http.Request) {
	var g store.Game
	if decode(r, &g) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	if r.PathValue("gameID") != "" {
		g.ID = r.PathValue("gameID")
	}
	g.ID = strings.TrimSpace(g.ID)
	g.Name = strings.TrimSpace(g.Name)
	if g.ID == "" || g.Name == "" || len(g.ID) > 64 || len(g.Name) > 100 || g.DefaultPort < 0 || g.DefaultPort > 65535 || g.MaxMembers < 2 || g.MaxMembers > 250 {
		fail(w, 400, "invalid_game")
		return
	}
	if g.Protocol == "" {
		g.Protocol = "udp"
	}
	if g.Discovery == "" {
		g.Discovery = "manual"
	}
	if e := a.repo.UpsertGame(r.Context(), g); e != nil {
		serverError(w, e)
		return
	}
	writeJSON(w, 200, g)
}
func (a *API) adminUpsertRelay(w http.ResponseWriter, r *http.Request) {
	var x store.Relay
	if decode(r, &x) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	if r.PathValue("relayID") != "" {
		x.ID = r.PathValue("relayID")
	}
	x.ID = strings.TrimSpace(x.ID)
	x.Name = strings.TrimSpace(x.Name)
	x.Region = strings.TrimSpace(x.Region)
	if x.ID == "" || x.Name == "" || x.Region == "" || strings.TrimSpace(x.Endpoint) == "" || len(x.ID) > 64 || len(x.Endpoint) > 255 || (x.Status != "active" && x.Status != "maintenance" && x.Status != "offline") {
		fail(w, 400, "invalid_relay")
		return
	}
	if x.CapacityMbps < 1 {
		x.CapacityMbps = 100
	}
	if e := a.repo.UpsertRelay(r.Context(), x); e != nil {
		serverError(w, e)
		return
	}
	writeJSON(w, 200, x)
}
func (a *API) createRoom(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		GameID   string `json:"gameId"`
		Region   string `json:"region"`
		Capacity int    `json:"capacity"`
		Password string `json:"password"`
	}
	if decode(r, &in) != nil {
		fail(w, 400, "invalid_json")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Region = strings.TrimSpace(in.Region)
	if len(in.Name) < 2 || len(in.Name) > 80 || in.Region == "" || in.Capacity < 2 || len(in.Password) > 72 {
		fail(w, 400, "invalid_room")
		return
	}
	room, e := a.repo.CreateRoom(r.Context(), who(r).ID, in.GameID, in.Name, in.Region, in.Capacity, in.Password)
	if e != nil {
		if errors.Is(e, store.ErrNotFound) {
			fail(w, 404, "game_not_found")
			return
		}
		fail(w, 400, "room_create_failed", e.Error())
		return
	}
	writeJSON(w, 201, roomDTO(room))
}
func (a *API) joinRoom(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if e := decode(r, &in); e != nil {
			fail(w, 400, "invalid_json")
			return
		}
	}
	room, e := a.repo.JoinRoom(r.Context(), who(r).ID, r.PathValue("roomID"), in.Password)
	if e != nil {
		switch {
		case errors.Is(e, store.ErrNotFound):
			fail(w, 404, "room_not_found")
		case errors.Is(e, store.ErrFull):
			fail(w, 409, "room_full")
		case errors.Is(e, store.ErrForbidden):
			fail(w, 403, "invalid_room_password")
		default:
			serverError(w, e)
		}
		return
	}
	writeJSON(w, 200, map[string]any{"roomId": room.ID, "joined": true, "room": roomDTO(room)})
}
func (a *API) leaveRoom(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 501, map[string]any{"error": "leave_not_implemented", "message": "房间成员离开接口将在数据面客户端接入时补齐"})
}
func (a *API) clientHeartbeat(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	if e := a.repo.TouchOnline(r.Context(), p.ID); e != nil {
		serverError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "server_time": time.Now().UTC(), "network_state": "control-plane-only", "virtual_adapter": "not_installed"})
}
func (a *API) clientNetworkStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"state": "not_connected", "virtual_adapter": "not_installed", "data_plane": "not_configured", "message": "当前交付为控制面 MVP；尚未创建虚拟网卡或转发游戏数据"})
}

func roomDTO(x store.Room) map[string]any {
	ping := 32
	if x.Region == "上海" {
		ping = 24
	} else if x.Region == "香港" {
		ping = 38
	} else if x.Region == "东京" {
		ping = 67
	}
	status := "开放中"
	if x.Status != "open" {
		status = "即将开始"
	}
	return map[string]any{"id": x.ID, "name": x.Name, "gameId": x.GameID, "gameName": x.GameName, "region": x.Region, "host": x.HostName, "players": x.Players, "capacity": x.Capacity, "ping": ping, "locked": x.Locked, "status": status, "virtual_network": x.Network, "my_ip": x.MyIP, "joined": x.Joined, "relay_id": x.RelayID}
}
func gameColor(id string) string {
	switch id {
	case "minecraft-java", "minecraft-bedrock":
		return "game-minecraft"
	case "terraria":
		return "game-terraria"
	case "stardew-valley":
		return "game-stardew"
	default:
		return "game-dontstarve"
	}
}
func gameInitials(n string) string {
	if len(n) >= 2 {
		return strings.ToUpper(n[:2])
	}
	return strings.ToUpper(n)
}
func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, e := a.authenticate(r)
		if e != nil {
			fail(w, 401, "unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), userKey, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
func (a *API) admin(next http.Handler) http.Handler {
	return a.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if who(r).Role != "admin" {
			fail(w, 403, "admin_required")
			return
		}
		next.ServeHTTP(w, r)
	}))
}
func (a *API) authenticate(r *http.Request) (principal, error) {
	h := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if h == "" {
		return principal{}, errors.New("missing bearer")
	}
	parsed, e := jwt.ParseWithClaims(h, &claims{}, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, errors.New("bad signing method")
		}
		return []byte(a.cfg.JWTSecret), nil
	}, jwt.WithIssuer(a.cfg.JWTIssuer), jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if e != nil || !parsed.Valid {
		return principal{}, errors.New("invalid token")
	}
	c, ok := parsed.Claims.(*claims)
	if !ok {
		return principal{}, errors.New("invalid claims")
	}
	u, e := a.repo.UserByID(r.Context(), c.Subject)
	if e != nil || u.Status != "active" || subtle.ConstantTimeCompare([]byte(u.Role), []byte(c.Role)) != 1 {
		return principal{}, errors.New("user unavailable")
	}
	return principal{ID: u.ID, Email: u.Email, Name: u.Name, Role: u.Role}, nil
}
func who(r *http.Request) principal { p, _ := r.Context().Value(userKey).(principal); return p }
func (a *API) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		for _, allowed := range a.cfg.AllowedOrigins {
			if origin == allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				break
			}
		}
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (a *API) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}
func (a *API) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("panic serving request", "panic", v, "path", r.URL.Path)
				fail(w, 500, "internal_error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	d := json.NewDecoder(io.LimitReader(r.Body, (1<<20)+1))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("request must contain one JSON value under 1MiB")
	}
	return nil
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code string, detail ...string) {
	msg := code
	if len(detail) > 0 {
		msg = detail[0]
	}
	writeJSON(w, status, map[string]any{"error": code, "message": msg})
}
func serverError(w http.ResponseWriter, e error) {
	slog.Error("API operation failed", "error", e)
	fail(w, 500, "internal_error")
}
