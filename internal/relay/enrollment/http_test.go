package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testVerifier struct {
	claims TicketClaims
	err    error
}

func (v testVerifier) Verify(string) (TicketClaims, error) { return v.claims, v.err }

type testRepository struct{ redeemed bool }

func (r *testRepository) RedeemEnrollment(_ context.Context, claims TicketClaims, session Session, _ time.Time) (Session, error) {
	if r.redeemed {
		return Session{}, ErrTicketReplay
	}
	r.redeemed = true
	return session, nil
}
func (*testRepository) CloseEnrollment(context.Context, string, time.Time) error { return nil }
func (*testRepository) ValidateEnrollment(context.Context, string, time.Time) (Session, error) {
	return Session{}, nil
}
func (*testRepository) PruneEnrollment(context.Context, time.Time) error { return nil }
func (*testRepository) ListActiveEnrollments(context.Context, time.Time) ([]Session, error) {
	return nil, nil
}
func (*testRepository) ResetRelaySessions(context.Context, time.Time) error { return nil }

func TestEnrollmentHandlerBoundsRequestAndDoesNotClaimDataPlane(t *testing.T) {
	repo := &testRepository{}
	claims := TicketClaims{UserID: "user", DeviceID: "device", RoomID: "room", Nonce: "0123456789abcdef0123456789abcdef0123456789abcdef", Expires: time.Now().Add(time.Minute)}
	handler := NewHandler(New(testVerifier{claims: claims}, repo))
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/enroll", strings.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request(`{"ticket":"signed","extra":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d", w.Code)
	}
	w := request(`{"ticket":"signed"}`)
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enrollment status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var out struct {
		State     string `json:"state"`
		DataPlane string `json:"data_plane"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.State != "enrollment_accepted" || out.DataPlane != "not_configured" {
		t.Fatalf("unexpected response: %+v", out)
	}
	if w := request(`{"ticket":"signed"}`); w.Code != http.StatusConflict {
		t.Fatalf("replay status=%d body=%s", w.Code, w.Body.String())
	}
	if w := request(`{"ticket":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty ticket status=%d", w.Code)
	}
	if w := request(`{"ticket":"` + strings.Repeat("x", maxEnrollmentBody) + `"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("oversized body status=%d", w.Code)
	}
}

func TestEnrollmentHandlerMapsInvalidSignatures(t *testing.T) {
	handler := NewHandler(New(testVerifier{err: errors.New("signature mismatch")}, &testRepository{}))
	r := httptest.NewRequest(http.MethodPost, "/v1/enroll", strings.NewReader(`{"ticket":"bad"}`))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestRelayEnrollmentDoesNotReturnIdentityRosterData(t *testing.T) {
	repo := &testRepository{}
	claims := TicketClaims{UserID: "user", DeviceID: "device", RoomID: "room", Nonce: "0123456789abcdef0123456789abcdef0123456789abcdef", Expires: time.Now().Add(time.Minute)}
	handler := NewHandler(New(testVerifier{claims: claims}, repo))
	request := httptest.NewRequest(http.MethodPost, "/v1/enroll", strings.NewReader(`{"ticket":"signed"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "identity_public_key") {
		t.Fatalf("relay enrollment exposed peer identity material: %s", response.Body.String())
	}
}
