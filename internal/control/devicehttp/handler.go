// Package devicehttp translates authenticated HTTP requests into device
// lifecycle and enrollment-ticket use cases.
package devicehttp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	domain "lanmesh/internal/domain/identity"
	identityusecase "lanmesh/internal/usecase/identity"
)

type Handler struct{ service *identityusecase.Service }

func New(service *identityusecase.Service) *Handler { return &Handler{service: service} }

func (h *Handler) List(w http.ResponseWriter, r *http.Request, ownerID string) {
	devices, err := h.service.ListDevices(r.Context(), ownerID)
	if errors.Is(err, domain.ErrUserInactive) {
		fail(w, 403, "user_inactive")
		return
	}
	if errors.Is(err, domain.ErrUserNotFound) {
		fail(w, 404, "user_not_found")
		return
	}
	if err != nil {
		fail(w, 500, "device_list_failed")
		return
	}
	out := make([]deviceDTO, 0, len(devices))
	for _, device := range devices {
		out = append(out, toDeviceDTO(device))
	}
	writeJSON(w, 200, map[string]any{"devices": out})
}

type deviceDTO struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func toDeviceDTO(device domain.Device) deviceDTO {
	return deviceDTO{ID: device.ID, Name: device.Name, CreatedAt: device.CreatedAt, RevokedAt: device.RevokedAt}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request, ownerID string) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, 400, "invalid_json")
		return
	}
	device, err := h.service.RegisterDevice(r.Context(), ownerID, in.Name)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidDeviceName):
			fail(w, 400, "invalid_device_name")
		case errors.Is(err, domain.ErrDeviceLimit):
			fail(w, 409, "device_limit_reached")
		case errors.Is(err, domain.ErrUserInactive):
			fail(w, 403, "user_inactive")
		case errors.Is(err, domain.ErrUserNotFound):
			fail(w, 404, "user_not_found")
		default:
			fail(w, 500, "device_registration_failed")
		}
		return
	}
	writeJSON(w, 201, map[string]any{"device": toDeviceDTO(device)})
}

func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request, ownerID string) {
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	err := h.service.RevokeDevice(r.Context(), ownerID, deviceID)
	if errors.Is(err, domain.ErrDeviceNotFound) {
		fail(w, 404, "device_not_found")
		return
	}
	if err != nil {
		fail(w, 500, "device_revocation_failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) RegisterIdentityKey(w http.ResponseWriter, r *http.Request, ownerID string) {
	var in struct {
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, 400, "invalid_json")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if err := h.service.DeviceOwner(r.Context(), ownerID, deviceID); errors.Is(err, domain.ErrDeviceNotFound) {
		fail(w, 404, "device_not_found")
		return
	} else if err != nil {
		fail(w, 500, "device_lookup_failed")
		return
	}
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(in.PublicKey))
	if err != nil || len(key) != 32 {
		fail(w, 400, "invalid_identity_key")
		return
	}
	signature, sigErr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(in.Signature))
	if sigErr != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(key), domain.IdentityKeyRegistrationMessage(deviceID, key), signature) {
		fail(w, 400, "invalid_identity_key_proof")
		return
	}
	err = h.service.RegisterDeviceIdentityKey(r.Context(), ownerID, deviceID, key)
	if errors.Is(err, domain.ErrDeviceNotFound) {
		fail(w, 404, "device_not_found")
		return
	}
	if errors.Is(err, domain.ErrDeviceRevoked) {
		fail(w, 403, "device_revoked")
		return
	}
	if errors.Is(err, domain.ErrIdentityKeyConflict) {
		fail(w, 409, "identity_key_already_registered")
		return
	}
	if err != nil {
		fail(w, 500, "identity_key_registration_failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListRoomPeers(w http.ResponseWriter, r *http.Request, ownerID string) {
	deviceID, sessionID, roomID := strings.TrimSpace(r.URL.Query().Get("device_id")), strings.TrimSpace(r.URL.Query().Get("session_id")), strings.TrimSpace(r.PathValue("roomID"))
	if deviceID == "" || sessionID == "" || roomID == "" {
		fail(w, 400, "invalid_peer_roster_scope")
		return
	}
	peers, err := h.service.RoomPeers(r.Context(), ownerID, deviceID, roomID, sessionID)
	if errors.Is(err, domain.ErrForbidden) || errors.Is(err, domain.ErrDeviceNotFound) {
		fail(w, 403, "room_peer_roster_denied")
		return
	}
	if err != nil {
		fail(w, 500, "room_peer_roster_failed")
		return
	}
	out := make([]map[string]any, 0, len(peers))
	for _, peer := range peers {
		out = append(out, map[string]any{"session_id": peer.SessionID, "device_id": peer.DeviceID, "client_ip": peer.ClientIP, "identity_public_key": base64.RawURLEncoding.EncodeToString(peer.IdentityPublicKey)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"peers": out})
}

func (h *Handler) CloseRoomSession(w http.ResponseWriter, r *http.Request, ownerID string) {
	var in struct {
		DeviceID string `json:"deviceId"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, 400, "invalid_json")
		return
	}
	deviceID, roomID, sessionID := strings.TrimSpace(in.DeviceID), strings.TrimSpace(r.PathValue("roomID")), strings.TrimSpace(r.PathValue("sessionID"))
	if err := h.service.CloseRoomSession(r.Context(), ownerID, deviceID, roomID, sessionID); errors.Is(err, domain.ErrForbidden) || errors.Is(err, domain.ErrDeviceNotFound) {
		fail(w, 403, "session_close_denied")
		return
	} else if err != nil {
		fail(w, 500, "session_close_failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) IssueRoomTicket(w http.ResponseWriter, r *http.Request, ownerID string) {
	var in struct {
		DeviceID string `json:"deviceId"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, 400, "invalid_json")
		return
	}
	deviceID, roomID := strings.TrimSpace(in.DeviceID), strings.TrimSpace(r.PathValue("roomID"))
	if deviceID == "" || roomID == "" {
		fail(w, 400, "invalid_ticket_scope")
		return
	}
	ticket, err := h.service.IssueRoomTicket(r.Context(), ownerID, deviceID, roomID)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrDeviceNotFound):
			fail(w, 404, "device_not_found")
		case errors.Is(err, domain.ErrDeviceRevoked):
			fail(w, 403, "device_revoked")
		case errors.Is(err, domain.ErrForbidden):
			fail(w, 403, "room_membership_required")
		case errors.Is(err, identityusecase.ErrTicketIssuerUnavailable):
			fail(w, 503, "ticket_issuer_unavailable")
		default:
			fail(w, 500, "ticket_issue_failed")
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"ticket": ticket.Token, "expires_at": ticket.ExpiresAt, "scope": map[string]string{"room_id": roomID, "device_id": deviceID}})
}

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(body) > 1<<20 {
		return errors.New("request body too large")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
