// Package enrollmentclient performs the HTTPS control-plane-to-relay
// enrollment handoff and polls the authenticated room peer roster.
package enrollmentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"lanmesh/internal/client/relaytransport"
	identitydomain "lanmesh/internal/domain/identity"
)

const maxResponseSize = 256 << 10

type Config struct {
	APIBase    string
	RelayBase  string
	APIToken   string
	DeviceID   string
	RoomID     string
	PrivateKey ed25519.PrivateKey
	HTTPClient *http.Client
}

type Enrollment struct {
	SessionID         string
	DeviceID          string
	RoomID            string
	Address           netip.Addr
	Network           string
	PacketKey         []byte
	IdentityPublicKey ed25519.PublicKey
	ExpiresAt         time.Time
}

type Client struct {
	cfg  Config
	http *http.Client
}

func New(config Config) (*Client, error) {
	api, err := url.Parse(strings.TrimRight(config.APIBase, "/"))
	if err != nil || api.Scheme != "https" || api.Host == "" {
		return nil, errors.New("API base URL must use HTTPS")
	}
	relay, err := url.Parse(strings.TrimRight(config.RelayBase, "/"))
	if err != nil || relay.Scheme != "https" || relay.Host == "" {
		return nil, errors.New("relay base URL must use HTTPS")
	}
	if strings.TrimSpace(config.APIToken) == "" || config.DeviceID == "" || config.RoomID == "" || len(config.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("API bearer token, device, room and Ed25519 key are required")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: httpsRedirectPolicy}
	} else {
		clone := *httpClient
		prior := httpClient.CheckRedirect
		clone.CheckRedirect = func(request *http.Request, via []*http.Request) error {
			if err := httpsRedirectPolicy(request, via); err != nil {
				return err
			}
			if prior != nil {
				return prior(request, via)
			}
			return nil
		}
		httpClient = &clone
	}
	config.APIBase = strings.TrimRight(config.APIBase, "/")
	config.RelayBase = strings.TrimRight(config.RelayBase, "/")
	return &Client{cfg: config, http: httpClient}, nil
}

func httpsRedirectPolicy(request *http.Request, via []*http.Request) error {
	if request.URL.Scheme != "https" {
		return errors.New("HTTPS downgrade redirect rejected")
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	return nil
}

func (c *Client) Enroll(ctx context.Context) (Enrollment, error) {
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	publicKey := c.cfg.PrivateKey.Public().(ed25519.PublicKey)
	proof := ed25519.Sign(c.cfg.PrivateKey, identityKeyRegistrationMessage(c.cfg.DeviceID, publicKey))
	keyRequest := map[string]string{"public_key": base64.RawURLEncoding.EncodeToString(publicKey), "signature": base64.RawURLEncoding.EncodeToString(proof)}
	if err := c.requestJSON(ctx, http.MethodPut, c.cfg.APIBase+"/api/v1/devices/"+url.PathEscape(c.cfg.DeviceID)+"/identity-key", keyRequest, true, nil); err != nil {
		return Enrollment{}, fmt.Errorf("register device identity key: %w", err)
	}
	if err := c.requestJSON(ctx, http.MethodPost, c.cfg.APIBase+"/api/v1/rooms/"+url.PathEscape(c.cfg.RoomID)+"/tickets", map[string]string{"deviceId": c.cfg.DeviceID}, true, &ticket); err != nil {
		return Enrollment{}, fmt.Errorf("request room ticket: %w", err)
	}
	if ticket.Ticket == "" {
		return Enrollment{}, errors.New("control plane returned empty room ticket")
	}

	var response struct {
		Session struct {
			ID          string     `json:"session_id"`
			DeviceID    string     `json:"device_id"`
			RoomID      string     `json:"room_id"`
			RoomNetwork string     `json:"room_network"`
			ClientIP    netip.Addr `json:"client_ip"`
			ExpiresAt   time.Time  `json:"expires_at"`
		} `json:"session"`
		PacketKey string `json:"packet_key"`
	}
	if err := c.requestJSON(ctx, http.MethodPost, c.cfg.RelayBase+"/v1/enroll", map[string]string{"ticket": ticket.Ticket}, false, &response); err != nil {
		return Enrollment{}, fmt.Errorf("relay enrollment: %w", err)
	}
	packetKey, err := base64.RawURLEncoding.DecodeString(response.PacketKey)
	if err != nil || len(packetKey) != 32 {
		return Enrollment{}, errors.New("relay returned invalid session packet key")
	}
	if response.Session.ID == "" || response.Session.DeviceID != c.cfg.DeviceID || response.Session.RoomID != c.cfg.RoomID || !response.Session.ClientIP.Is4() {
		zero(packetKey)
		return Enrollment{}, errors.New("relay session is outside requested room/device scope")
	}
	return Enrollment{SessionID: response.Session.ID, DeviceID: response.Session.DeviceID, RoomID: response.Session.RoomID, Address: response.Session.ClientIP, Network: response.Session.RoomNetwork, PacketKey: packetKey, IdentityPublicKey: append(ed25519.PublicKey(nil), publicKey...), ExpiresAt: response.Session.ExpiresAt}, nil
}

func (c *Client) Peers(ctx context.Context, session Enrollment) ([]relaytransport.Peer, error) {
	endpoint := c.cfg.APIBase + "/api/v1/rooms/" + url.PathEscape(session.RoomID) + "/peers?session_id=" + url.QueryEscape(session.SessionID) + "&device_id=" + url.QueryEscape(session.DeviceID)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.cfg.APIToken)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, responseError(response)
	}
	var body struct {
		Peers []struct {
			SessionID   string     `json:"session_id"`
			DeviceID    string     `json:"device_id"`
			Address     netip.Addr `json:"client_ip"`
			IdentityKey string     `json:"identity_public_key"`
		} `json:"peers"`
	}
	if err = decodeJSON(response, &body); err != nil {
		return nil, err
	}
	out := make([]relaytransport.Peer, 0, len(body.Peers))
	for _, item := range body.Peers {
		key, e := base64.RawURLEncoding.DecodeString(item.IdentityKey)
		if e != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("peer roster contains invalid Ed25519 identity key")
		}
		if item.SessionID == session.SessionID {
			continue
		}
		out = append(out, relaytransport.Peer{SessionID: item.SessionID, DeviceID: item.DeviceID, Address: item.Address, IdentityKey: ed25519.PublicKey(key)})
	}
	return out, nil
}

func (c *Client) CloseSession(ctx context.Context, session Enrollment) error {
	endpoint := c.cfg.APIBase + "/api/v1/rooms/" + url.PathEscape(session.RoomID) + "/sessions/" + url.PathEscape(session.SessionID)
	body, _ := json.Marshal(map[string]string{"deviceId": session.DeviceID})
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.cfg.APIToken)
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return responseError(response)
	}
	return nil
}

func (c *Client) requestJSON(ctx context.Context, method, endpoint string, input any, controlPlane bool, output any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if controlPlane {
		request.Header.Set("Authorization", "Bearer "+c.cfg.APIToken)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return responseError(response)
	}
	if output == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseSize))
		return err
	}
	return decodeJSON(response, output)
}

func responseError(response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	return fmt.Errorf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
}

func decodeJSON(response *http.Response, target any) error {
	defer response.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(response.Body, maxResponseSize+1))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func identityKeyRegistrationMessage(deviceID string, publicKey []byte) []byte {
	return identitydomain.IdentityKeyRegistrationMessage(deviceID, publicKey)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
