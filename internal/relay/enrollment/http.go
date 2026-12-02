package enrollment

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const maxEnrollmentBody = 16 << 10

type Handler struct {
	service  *Service
	onEnroll func(Session) error
}

func NewHandler(service *Service, onEnroll ...func(Session) error) *Handler {
	h := &Handler{service: service}
	if len(onEnroll) != 0 {
		h.onEnroll = onEnroll[0]
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
		http.NotFound(w, r)
		return
	}
	var in struct {
		Ticket string `json:"ticket"`
	}
	if err := decodeEnrollment(r, &in); err != nil || in.Ticket == "" {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	session, err := h.service.Enroll(r.Context(), in.Ticket)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidTicket):
			writeEnrollmentError(w, http.StatusUnauthorized, "invalid_ticket")
		case errors.Is(err, ErrTicketReplay):
			writeEnrollmentError(w, http.StatusConflict, "ticket_replayed")
		case errors.Is(err, ErrSessionActive):
			writeEnrollmentError(w, http.StatusConflict, "device_session_active")
		case errors.Is(err, ErrUnauthorized):
			writeEnrollmentError(w, http.StatusForbidden, "enrollment_denied")
		default:
			writeEnrollmentError(w, http.StatusInternalServerError, "enrollment_failed")
		}
		return
	}
	if h.onEnroll != nil {
		if err := h.onEnroll(session); err != nil {
			_ = h.service.Close(r.Context(), session.ID)
			writeEnrollmentError(w, http.StatusServiceUnavailable, "relay_session_capacity")
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeEnrollmentJSON(w, http.StatusCreated, map[string]any{
		"state":      "enrollment_accepted",
		"data_plane": "not_configured",
		"session":    map[string]any{"session_id": session.ID, "user_id": session.UserID, "device_id": session.DeviceID, "room_id": session.RoomID, "room_network": session.RoomNetwork, "client_ip": session.ClientIP, "created_at": session.CreatedAt, "expires_at": session.ExpiresAt},
		"packet_key": base64.RawURLEncoding.EncodeToString(session.PacketKey),
	})
}

func decodeEnrollment(r *http.Request, v any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEnrollmentBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxEnrollmentBody {
		return errors.New("enrollment request too large")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}

func writeEnrollmentError(w http.ResponseWriter, status int, code string) {
	writeEnrollmentJSON(w, status, map[string]string{"error": code})
}

func writeEnrollmentJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
