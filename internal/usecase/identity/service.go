// Package identity coordinates device lifecycle and room-scoped enrollment
// ticket issuance through consumer-owned ports.
package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	domain "lanmesh/internal/domain/identity"
)

var ErrTicketIssuerUnavailable = errors.New("room ticket issuer unavailable")

type DeviceRepository interface {
	ListDevices(context.Context, string) ([]domain.Device, error)
	RegisterDevice(context.Context, string, string) (domain.Device, error)
	RegisterDeviceIdentityKey(context.Context, string, string, []byte) error
	DeviceOwner(context.Context, string, string) error
	RoomPeers(context.Context, string, string, string, string, time.Time) ([]domain.RoomPeer, error)
	CloseRoomSession(context.Context, string, string, string, string, time.Time) error
	RevokeDevice(context.Context, string, string) error
	WithAuthorizedRoomDevice(context.Context, string, string, string, func(domain.Device) error) error
}

func (s *Service) RegisterDeviceIdentityKey(ctx context.Context, ownerID, deviceID string, publicKey []byte) error {
	if s == nil || s.repo == nil {
		return errors.New("device repository unavailable")
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(deviceID) == "" || len(publicKey) != 32 {
		return domain.ErrForbidden
	}
	return s.repo.RegisterDeviceIdentityKey(ctx, ownerID, deviceID, append([]byte(nil), publicKey...))
}

func (s *Service) DeviceOwner(ctx context.Context, ownerID, deviceID string) error {
	if s == nil || s.repo == nil {
		return errors.New("device repository unavailable")
	}
	return s.repo.DeviceOwner(ctx, ownerID, deviceID)
}

func (s *Service) RoomPeers(ctx context.Context, ownerID, deviceID, roomID, sessionID string) ([]domain.RoomPeer, error) {
	if s == nil || s.repo == nil {
		return nil, errors.New("device repository unavailable")
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(roomID) == "" || strings.TrimSpace(sessionID) == "" {
		return nil, domain.ErrForbidden
	}
	return s.repo.RoomPeers(ctx, ownerID, deviceID, roomID, sessionID, time.Now().UTC())
}

func (s *Service) CloseRoomSession(ctx context.Context, ownerID, deviceID, roomID, sessionID string) error {
	if s == nil || s.repo == nil {
		return errors.New("device repository unavailable")
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(roomID) == "" || strings.TrimSpace(sessionID) == "" {
		return domain.ErrForbidden
	}
	return s.repo.CloseRoomSession(ctx, ownerID, deviceID, roomID, sessionID, time.Now().UTC())
}

type IssuedTicket struct {
	Token     string
	ExpiresAt time.Time
}

type TicketIssuer interface {
	Issue(userID, deviceID, roomID string) (IssuedTicket, error)
}

type Service struct {
	repo   DeviceRepository
	issuer TicketIssuer
}

func New(repo DeviceRepository, issuer TicketIssuer) *Service {
	return &Service{repo: repo, issuer: issuer}
}

func (s *Service) RegisterDevice(ctx context.Context, ownerID, name string) (domain.Device, error) {
	if s == nil || s.repo == nil {
		return domain.Device{}, errors.New("device repository unavailable")
	}
	name, err := domain.NormalizeDeviceName(name)
	if err != nil {
		return domain.Device{}, err
	}
	return s.repo.RegisterDevice(ctx, ownerID, name)
}

func (s *Service) ListDevices(ctx context.Context, ownerID string) ([]domain.Device, error) {
	if s == nil || s.repo == nil {
		return nil, errors.New("device repository unavailable")
	}
	if strings.TrimSpace(ownerID) == "" {
		return nil, domain.ErrForbidden
	}
	return s.repo.ListDevices(ctx, ownerID)
}

func (s *Service) RevokeDevice(ctx context.Context, ownerID, deviceID string) error {
	if s == nil || s.repo == nil {
		return errors.New("device repository unavailable")
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(deviceID) == "" {
		return domain.ErrDeviceNotFound
	}
	return s.repo.RevokeDevice(ctx, ownerID, deviceID)
}

func (s *Service) IssueRoomTicket(ctx context.Context, ownerID, deviceID, roomID string) (IssuedTicket, error) {
	if s == nil || s.repo == nil {
		return IssuedTicket{}, errors.New("device repository unavailable")
	}
	if s.issuer == nil {
		return IssuedTicket{}, ErrTicketIssuerUnavailable
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(roomID) == "" {
		return IssuedTicket{}, domain.ErrForbidden
	}
	var issued IssuedTicket
	err := s.repo.WithAuthorizedRoomDevice(ctx, ownerID, deviceID, roomID, func(device domain.Device) error {
		if device.OwnerID != ownerID {
			return domain.ErrForbidden
		}
		if !device.Active() {
			return domain.ErrDeviceRevoked
		}
		var issueErr error
		issued, issueErr = s.issuer.Issue(ownerID, device.ID, roomID)
		return issueErr
	})
	if err != nil {
		return IssuedTicket{}, err
	}
	return issued, nil
}
