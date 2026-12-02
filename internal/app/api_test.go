package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lanmesh/internal/config"
	identitydomain "lanmesh/internal/domain/identity"
	"lanmesh/internal/relay/enrollment"
	"lanmesh/internal/security/agentticket"
	"lanmesh/internal/store"
	identityusecase "lanmesh/internal/usecase/identity"
)

func testAPI(t *testing.T) (*API, *store.Memory) {
	t.Helper()
	cfg := config.Config{Mode: "test", JWTSecret: "unit-test-jwt-secret-with-more-than-32-bytes", AgentTicketSecret: "test-agent-ticket-secret-32-bytes-minimum", RelayPacketKeySecret: "integration-relay-packet-key-secret-32-bytes-minimum", JWTIssuer: "test", AdminEmail: "admin@lanmesh.test", AdminPassword: "admin-password-very-long", AllowRegistration: true, AllowedOrigins: []string{"http://localhost:5173"}}
	m := store.NewMemory()
	if e := m.EnsureAdmin(context.Background(), cfg.AdminEmail, cfg.AdminPassword, "Admin"); e != nil {
		t.Fatal(e)
	}
	for _, g := range []store.Game{{ID: "minecraft-java", Name: "Minecraft Java", Protocol: "tcp+udp", Discovery: "multicast", MaxMembers: 12, Enabled: true}} {
		if e := m.UpsertGame(context.Background(), g); e != nil {
			t.Fatal(e)
		}
	}
	issuer, err := agentticket.New(cfg.AgentTicketSecret)
	if err != nil {
		t.Fatal(err)
	}
	deviceRepo, ok := any(m).(identityusecase.DeviceRepository)
	if !ok {
		t.Fatal("memory storage does not implement device repository")
	}
	a := New(cfg, m, identityusecase.New(deviceRepo, issuer))
	return a, m
}
func request(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, &b)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func tokenFor(t *testing.T, h http.Handler, email, password string) string {
	t.Helper()
	w := request(t, h, "POST", "/api/v1/auth/login", "", map[string]string{"email": email, "password": password})
	if w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Token
}

func TestAuthRoleRoomAndNetworkStatus(t *testing.T) {
	a, m := testAPI(t)
	defer m.Close()
	h := a.Handler()
	adminToken := tokenFor(t, h, "admin@lanmesh.test", "admin-password-very-long")
	reg := request(t, h, "POST", "/api/v1/auth/register", "", map[string]string{"email": "player@example.test", "name": "Player", "password": "player-password-123"})
	if reg.Code != 200 {
		t.Fatalf("register=%d %s", reg.Code, reg.Body.String())
	}
	var playerSession struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(reg.Body.Bytes(), &playerSession)
	if w := request(t, h, "GET", "/api/v1/admin/overview", playerSession.Token, nil); w.Code != 403 {
		t.Fatalf("player admin access must be forbidden, got %d", w.Code)
	}
	room := request(t, h, "POST", "/api/v1/rooms", playerSession.Token, map[string]any{"name": "Local LAN test", "gameId": "minecraft-java", "region": "本机", "capacity": 8})
	if room.Code != 201 {
		t.Fatalf("create room=%d %s", room.Code, room.Body.String())
	}
	var created struct {
		ID      string `json:"id"`
		Network string `json:"virtual_network"`
		MyIP    string `json:"my_ip"`
	}
	_ = json.Unmarshal(room.Body.Bytes(), &created)
	if created.Network == "" || created.MyIP == "" {
		t.Fatalf("room virtual allocation absent: %+v", created)
	}
	status := request(t, h, "GET", "/api/v1/client/network", playerSession.Token, nil)
	if status.Code != 200 || !bytes.Contains(status.Body.Bytes(), []byte("not_installed")) {
		t.Fatalf("network status should be honest MVP status: %d %s", status.Code, status.Body.String())
	}
	join := request(t, h, "POST", "/api/v1/rooms/"+created.ID+"/join", adminToken, nil)
	if join.Code != 200 {
		t.Fatalf("second client join=%d %s", join.Code, join.Body.String())
	}
}

func TestAgentTicketPublicKeyEndpointPublishesOnlyVerifierMaterial(t *testing.T) {
	a, m := testAPI(t)
	defer m.Close()
	w := request(t, a.Handler(), http.MethodGet, "/api/v1/agent-ticket-key", "", nil)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("public key endpoint status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["algorithm"] != "EdDSA" || body["issuer"] != agentticket.Issuer || body["audience"] != agentticket.Audience || body["public_key"] == "" {
		t.Fatalf("unexpected key metadata: %v", body)
	}
	if strings.Contains(w.Body.String(), a.cfg.AgentTicketSecret) || strings.Contains(w.Body.String(), a.cfg.JWTSecret) {
		t.Fatal("key endpoint exposed a signing secret")
	}
}

func TestDeviceEnrollmentTicketAuthorization(t *testing.T) {
	a, m := testAPI(t)
	defer m.Close()
	h := a.Handler()

	if w := request(t, h, "POST", "/api/v1/devices", "", map[string]string{"name": "Player PC"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous device registration status=%d body=%s", w.Code, w.Body.String())
	}
	if w := request(t, h, "POST", "/api/v1/rooms/room/tickets", "", map[string]string{"deviceId": "device"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous ticket request status=%d body=%s", w.Code, w.Body.String())
	}
	playerReg := request(t, h, "POST", "/api/v1/auth/register", "", map[string]string{"email": "device-owner@example.test", "name": "Device Owner", "password": "{{SECRET_h3fj4lpl}}"})
	if playerReg.Code != http.StatusOK {
		t.Fatalf("player register=%d %s", playerReg.Code, playerReg.Body.String())
	}
	var playerSession struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(playerReg.Body.Bytes(), &playerSession); err != nil {
		t.Fatal(err)
	}
	ownerToken := playerSession.Token

	roomResponse := request(t, h, "POST", "/api/v1/rooms", ownerToken, map[string]any{"name": "Device room", "gameId": "minecraft-java", "region": "local", "capacity": 4})
	if roomResponse.Code != http.StatusCreated {
		t.Fatalf("create room=%d %s", roomResponse.Code, roomResponse.Body.String())
	}
	var room struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(roomResponse.Body.Bytes(), &room); err != nil {
		t.Fatal(err)
	}

	badName := request(t, h, "POST", "/api/v1/devices", ownerToken, map[string]string{"name": "invalid\nname"})
	if badName.Code != http.StatusBadRequest {
		t.Fatalf("invalid device name status=%d body=%s", badName.Code, badName.Body.String())
	}
	unknownField := request(t, h, "POST", "/api/v1/devices", ownerToken, map[string]string{"name": "PC", "ownerId": "attacker"})
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unknown identity field should be rejected: %d %s", unknownField.Code, unknownField.Body.String())
	}
	oversized := request(t, h, "POST", "/api/v1/devices", ownerToken, map[string]string{"name": strings.Repeat("x", (1<<20)+1)})
	if oversized.Code != http.StatusBadRequest {
		t.Fatalf("oversized body should be rejected: %d", oversized.Code)
	}
	created := request(t, h, "POST", "/api/v1/devices", ownerToken, map[string]string{"name": "Gaming PC"})
	if created.Code != http.StatusCreated {
		t.Fatalf("device registration=%d %s", created.Code, created.Body.String())
	}
	var deviceResponse struct {
		Device struct {
			ID      string `json:"id"`
			OwnerID string `json:"owner_id"`
		} `json:"device"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &deviceResponse); err != nil {
		t.Fatal(err)
	}
	if deviceResponse.Device.ID == "" || deviceResponse.Device.OwnerID != "" {
		t.Fatalf("missing device identity: %s", created.Body.String())
	}
	identityPublic, identityPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	registerIdentity := func(public ed25519.PublicKey, private ed25519.PrivateKey) *httptest.ResponseRecorder {
		proof := ed25519.Sign(private, identitydomain.IdentityKeyRegistrationMessage(deviceResponse.Device.ID, public))
		return request(t, h, http.MethodPut, "/api/v1/devices/"+deviceResponse.Device.ID+"/identity-key", ownerToken, map[string]string{"public_key": base64.RawURLEncoding.EncodeToString(public), "signature": base64.RawURLEncoding.EncodeToString(proof)})
	}
	if response := registerIdentity(identityPublic, identityPrivate); response.Code != http.StatusNoContent {
		t.Fatalf("register identity key=%d %s", response.Code, response.Body.String())
	}
	otherPublic, otherPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	if response := registerIdentity(otherPublic, otherPrivate); response.Code != http.StatusConflict {
		t.Fatalf("identity key replacement status=%d %s", response.Code, response.Body.String())
	}
	badProof := request(t, h, http.MethodPut, "/api/v1/devices/"+deviceResponse.Device.ID+"/identity-key", ownerToken, map[string]string{"public_key": base64.RawURLEncoding.EncodeToString(identityPublic), "signature": base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))})
	if badProof.Code != http.StatusBadRequest {
		t.Fatalf("invalid identity proof status=%d", badProof.Code)
	}
	listed := request(t, h, "GET", "/api/v1/devices", ownerToken, nil)
	if listed.Code != http.StatusOK || !bytes.Contains(listed.Body.Bytes(), []byte(deviceResponse.Device.ID)) {
		t.Fatalf("device list status=%d body=%s", listed.Code, listed.Body.String())
	}
	if bytes.Contains(listed.Body.Bytes(), []byte("device-owner@example.test")) {
		t.Fatal("device response disclosed owner identity")
	}

	// A valid ticket is available only to the authenticated room member and binds
	// that member's device and room. It does not change the network status.
	issue := func(token, deviceID string) *httptest.ResponseRecorder {
		return request(t, h, "POST", "/api/v1/rooms/"+room.ID+"/tickets", token, map[string]string{"deviceId": deviceID})
	}
	valid := issue(ownerToken, deviceResponse.Device.ID)
	if valid.Code != http.StatusOK {
		t.Fatalf("ticket issue=%d %s", valid.Code, valid.Body.String())
	}
	var ticketResponse struct {
		Ticket string `json:"ticket"`
		Scope  struct {
			RoomID   string `json:"room_id"`
			DeviceID string `json:"device_id"`
		} `json:"scope"`
	}
	if err := json.Unmarshal(valid.Body.Bytes(), &ticketResponse); err != nil {
		t.Fatal(err)
	}
	issuer, err := agentticket.New(a.cfg.AgentTicketSecret)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Parse(ticketResponse.Ticket)
	if err != nil {
		t.Fatalf("parse issued ticket: %v", err)
	}
	owner, err := m.UserByEmail(context.Background(), "device-owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if claims.RoomID != room.ID || claims.DeviceID != deviceResponse.Device.ID || claims.Subject != owner.ID {
		t.Fatalf("ticket not bound to authorization scope: %+v", claims)
	}
	if ticketResponse.Scope.RoomID != room.ID || ticketResponse.Scope.DeviceID != deviceResponse.Device.ID {
		t.Fatalf("wrong response scope: %+v", ticketResponse.Scope)
	}
	verifier, err := enrollment.NewEd25519TicketVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	enrollmentService := enrollment.New(verifier, m)
	activeSession, err := enrollmentService.Enroll(context.Background(), ticketResponse.Ticket)
	if err != nil {
		t.Fatalf("redeem API-issued ticket: %v", err)
	}
	peerReg := request(t, h, http.MethodPost, "/api/v1/auth/register", "", map[string]string{"email": "roster-peer@example.test", "name": "Roster Peer", "password": "{{SECRET_k2e5prcd}}"})
	var peerLogin struct {
		Token string `json:"token"`
	}
	if peerReg.Code != http.StatusOK || json.Unmarshal(peerReg.Body.Bytes(), &peerLogin) != nil {
		t.Fatalf("peer registration: %d %s", peerReg.Code, peerReg.Body.String())
	}
	peerDeviceResponse := request(t, h, http.MethodPost, "/api/v1/devices", peerLogin.Token, map[string]string{"name": "Peer device"})
	var peerDevice struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
	}
	if peerDeviceResponse.Code != http.StatusCreated || json.Unmarshal(peerDeviceResponse.Body.Bytes(), &peerDevice) != nil {
		t.Fatalf("peer device registration: %d %s", peerDeviceResponse.Code, peerDeviceResponse.Body.String())
	}
	peerPublic, peerPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	peerProof := ed25519.Sign(peerPrivate, identitydomain.IdentityKeyRegistrationMessage(peerDevice.Device.ID, peerPublic))
	if response := request(t, h, http.MethodPut, "/api/v1/devices/"+peerDevice.Device.ID+"/identity-key", peerLogin.Token, map[string]string{"public_key": base64.RawURLEncoding.EncodeToString(peerPublic), "signature": base64.RawURLEncoding.EncodeToString(peerProof)}); response.Code != http.StatusNoContent {
		t.Fatalf("peer identity registration: %d %s", response.Code, response.Body.String())
	}
	if response := request(t, h, http.MethodPost, "/api/v1/rooms/"+room.ID+"/join", peerLogin.Token, nil); response.Code != http.StatusOK {
		t.Fatalf("peer join: %d %s", response.Code, response.Body.String())
	}
	peerTicketResponse := request(t, h, http.MethodPost, "/api/v1/rooms/"+room.ID+"/tickets", peerLogin.Token, map[string]string{"deviceId": peerDevice.Device.ID})
	var peerTicket struct {
		Ticket string `json:"ticket"`
	}
	if peerTicketResponse.Code != http.StatusOK || json.Unmarshal(peerTicketResponse.Body.Bytes(), &peerTicket) != nil {
		t.Fatalf("peer ticket: %d %s", peerTicketResponse.Code, peerTicketResponse.Body.String())
	}
	peerSession, err := enrollmentService.Enroll(context.Background(), peerTicket.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	roster := request(t, h, http.MethodGet, "/api/v1/rooms/"+room.ID+"/peers?device_id="+deviceResponse.Device.ID+"&session_id="+activeSession.ID, ownerToken, nil)
	if roster.Code != http.StatusOK || !bytes.Contains(roster.Body.Bytes(), []byte(peerSession.ID)) || !bytes.Contains(roster.Body.Bytes(), []byte(base64.RawURLEncoding.EncodeToString(peerPublic))) {
		t.Fatalf("authorized owner roster status=%d body=%s", roster.Code, roster.Body.String())
	}
	if peerRoster := request(t, h, http.MethodGet, "/api/v1/rooms/"+room.ID+"/peers?device_id="+peerDevice.Device.ID+"&session_id="+peerSession.ID, peerLogin.Token, nil); peerRoster.Code != http.StatusOK || bytes.Contains(peerRoster.Body.Bytes(), []byte(peerSession.ID)) {
		t.Fatalf("peer roster included caller's own session: %d %s", peerRoster.Code, peerRoster.Body.String())
	}
	if wrongRoster := request(t, h, http.MethodGet, "/api/v1/rooms/"+room.ID+"/peers?device_id="+deviceResponse.Device.ID+"&session_id=bogus", ownerToken, nil); wrongRoster.Code != http.StatusForbidden {
		t.Fatalf("roster accepted an unknown session: %d %s", wrongRoster.Code, wrongRoster.Body.String())
	}
	if wrongClose := request(t, h, http.MethodDelete, "/api/v1/rooms/"+room.ID+"/sessions/bogus", ownerToken, map[string]string{"deviceId": deviceResponse.Device.ID}); wrongClose.Code != http.StatusForbidden {
		t.Fatalf("close accepted an unknown session: %d %s", wrongClose.Code, wrongClose.Body.String())
	}
	if closeResponse := request(t, h, http.MethodDelete, "/api/v1/rooms/"+room.ID+"/sessions/"+activeSession.ID, ownerToken, map[string]string{"deviceId": deviceResponse.Device.ID}); closeResponse.Code != http.StatusNoContent {
		t.Fatalf("close own session: %d %s", closeResponse.Code, closeResponse.Body.String())
	}
	if closePeer := request(t, h, http.MethodDelete, "/api/v1/rooms/"+room.ID+"/sessions/"+peerSession.ID, peerLogin.Token, map[string]string{"deviceId": peerDevice.Device.ID}); closePeer.Code != http.StatusNoContent {
		t.Fatalf("close peer session: %d %s", closePeer.Code, closePeer.Body.String())
	}
	if _, err = enrollmentService.Validate(context.Background(), activeSession.ID); err == nil {
		t.Fatal("closed session still validates")
	}
	if _, err = m.RoomPeers(context.Background(), owner.ID, deviceResponse.Device.ID, room.ID, activeSession.ID, time.Now()); err == nil {
		t.Fatal("closed session can still fetch peer roster")
	}
	if roster := request(t, h, http.MethodGet, "/api/v1/rooms/"+room.ID+"/peers?device_id="+deviceResponse.Device.ID+"&session_id=not-a-session", ownerToken, nil); roster.Code != http.StatusForbidden {
		t.Fatalf("roster must require this device's active enrolled session: %d %s", roster.Code, roster.Body.String())
	}
	if close := request(t, h, http.MethodDelete, "/api/v1/rooms/"+room.ID+"/sessions/not-a-session", ownerToken, map[string]string{"deviceId": deviceResponse.Device.ID}); close.Code != http.StatusForbidden {
		t.Fatalf("close must require a session owned by this device: %d %s", close.Code, close.Body.String())
	}
	secondTicket := issue(ownerToken, deviceResponse.Device.ID)
	var secondTicketResponse struct {
		Ticket string `json:"ticket"`
	}
	if secondTicket.Code != http.StatusOK || json.Unmarshal(secondTicket.Body.Bytes(), &secondTicketResponse) != nil || secondTicketResponse.Ticket == ticketResponse.Ticket {
		t.Fatal("each issued bearer ticket should have a fresh nonce")
	}
	network := request(t, h, "GET", "/api/v1/client/network", ownerToken, nil)
	if network.Code != http.StatusOK || !bytes.Contains(network.Body.Bytes(), []byte("not_installed")) {
		t.Fatalf("ticket issuance must not claim an installed/connected dataplane: %d %s", network.Code, network.Body.String())
	}

	outsiderReg := request(t, h, "POST", "/api/v1/auth/register", "", map[string]string{"email": "ticket-outsider@example.test", "name": "Ticket Outsider", "password": "{{SECRET_k2e5prcd}}"})
	if outsiderReg.Code != http.StatusOK {
		t.Fatalf("outsider register=%d %s", outsiderReg.Code, outsiderReg.Body.String())
	}
	var outsiderSession struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(outsiderReg.Body.Bytes(), &outsiderSession); err != nil {
		t.Fatal(err)
	}
	outsiderDevice := request(t, h, "POST", "/api/v1/devices", outsiderSession.Token, map[string]string{"name": "Outsider PC"})
	var outsiderDeviceResponse struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
	}
	if err := json.Unmarshal(outsiderDevice.Body.Bytes(), &outsiderDeviceResponse); err != nil {
		t.Fatal(err)
	}
	if roster := request(t, h, http.MethodGet, "/api/v1/rooms/"+room.ID+"/peers?device_id="+outsiderDeviceResponse.Device.ID+"&session_id=unknown", outsiderSession.Token, nil); roster.Code != http.StatusForbidden {
		t.Fatalf("nonmember peer roster must be denied: %d %s", roster.Code, roster.Body.String())
	}
	if denied := issue(outsiderSession.Token, outsiderDeviceResponse.Device.ID); denied.Code != http.StatusForbidden {
		t.Fatalf("non-member ticket should be forbidden: %d %s", denied.Code, denied.Body.String())
	}
	if wrongOwner := issue(ownerToken, outsiderDeviceResponse.Device.ID); wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("wrong-owner device should not be usable: %d %s", wrongOwner.Code, wrongOwner.Body.String())
	}

	if revoked := request(t, h, "DELETE", "/api/v1/devices/"+deviceResponse.Device.ID, ownerToken, nil); revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke device=%d %s", revoked.Code, revoked.Body.String())
	}
	if revokedTicket := issue(ownerToken, deviceResponse.Device.ID); revokedTicket.Code != http.StatusForbidden {
		t.Fatalf("revoked device must not get ticket: %d %s", revokedTicket.Code, revokedTicket.Body.String())
	}
}

func TestSuspendedUserCannotRegisterDevicesOrIssueTickets(t *testing.T) {
	a, m := testAPI(t)
	defer m.Close()
	h := a.Handler()
	registered := request(t, h, "POST", "/api/v1/auth/register", "", map[string]string{"email": "suspended@example.test", "name": "Suspended", "password": "{{SECRET_gz64nrfu}}"})
	var session struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(registered.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	user, err := m.UserByEmail(context.Background(), "suspended@example.test")
	if err != nil {
		t.Fatal(err)
	}
	roomResponse := request(t, h, "POST", "/api/v1/rooms", session.Token, map[string]any{"name": "Before suspension", "gameId": "minecraft-java", "region": "local", "capacity": 4})
	if roomResponse.Code != http.StatusCreated {
		t.Fatalf("create room=%d %s", roomResponse.Code, roomResponse.Body.String())
	}
	var room struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(roomResponse.Body.Bytes(), &room); err != nil {
		t.Fatal(err)
	}
	deviceResponse := request(t, h, "POST", "/api/v1/devices", session.Token, map[string]string{"name": "Before suspension"})
	var device struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
	}
	if deviceResponse.Code != http.StatusCreated || json.Unmarshal(deviceResponse.Body.Bytes(), &device) != nil {
		t.Fatalf("register device=%d %s", deviceResponse.Code, deviceResponse.Body.String())
	}
	if err := m.SetUserStatus(context.Background(), user.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if response := request(t, h, "POST", "/api/v1/devices", session.Token, map[string]string{"name": "Suspended PC"}); response.Code != http.StatusUnauthorized {
		t.Fatalf("suspended user must not register devices: %d %s", response.Code, response.Body.String())
	}
	if response := request(t, h, "POST", "/api/v1/rooms/"+room.ID+"/tickets", session.Token, map[string]string{"deviceId": device.Device.ID}); response.Code != http.StatusUnauthorized {
		t.Fatalf("suspended user must not issue room ticket: %d %s", response.Code, response.Body.String())
	}
}

func TestClientSimulationUsesSameMachineUDP(t *testing.T) {
	server, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	client, e := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	want := []byte("lanmesh-same-machine-simulation")
	if _, e = client.Write(want); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 1024)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, addr, e := server.ReadFromUDP(buf)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("server got %q", buf[:n])
	}
	if _, e = server.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr); e != nil {
		t.Fatal(e)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, e = client.Read(buf)
	if e != nil {
		t.Fatal(e)
	}
	if string(buf[:n]) != "echo:"+string(want) {
		t.Fatalf("client got %q", buf[:n])
	}
}
