package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	domain "lanmesh/internal/domain/identity"
)

type fakeDeviceRepository struct {
	device                  domain.Device
	err                     error
	owner, deviceID, roomID string
}

func (f *fakeDeviceRepository) ListDevices(context.Context, string) ([]domain.Device, error) {
	return nil, nil
}
func (f *fakeDeviceRepository) RegisterDevice(_ context.Context, owner, name string) (domain.Device, error) {
	return domain.Device{ID: "device-1", OwnerID: owner, Name: name}, nil
}
func (*fakeDeviceRepository) RegisterDeviceIdentityKey(context.Context, string, string, []byte) error {
	return nil
}
func (*fakeDeviceRepository) DeviceOwner(context.Context, string, string) error { return nil }
func (*fakeDeviceRepository) RoomPeers(context.Context, string, string, string, string, time.Time) ([]domain.RoomPeer, error) {
	return nil, nil
}
func (*fakeDeviceRepository) CloseRoomSession(context.Context, string, string, string, string, time.Time) error {
	return nil
}
func (f *fakeDeviceRepository) RevokeDevice(context.Context, string, string) error { return nil }
func (f *fakeDeviceRepository) WithAuthorizedRoomDevice(_ context.Context, owner, device, room string, issue func(domain.Device) error) error {
	f.owner, f.deviceID, f.roomID = owner, device, room
	if f.err != nil {
		return f.err
	}
	return issue(f.device)
}

type fakeTicketIssuer struct{ calls int }

func (f *fakeTicketIssuer) Issue(user, device, room string) (IssuedTicket, error) {
	f.calls++
	return IssuedTicket{Token: user + ":" + device + ":" + room, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func TestIssueRoomTicketRequiresRepositoryAuthorization(t *testing.T) {
	repo := &fakeDeviceRepository{device: domain.Device{ID: "device-1", OwnerID: "user-1"}}
	issuer := &fakeTicketIssuer{}
	svc := New(repo, issuer)
	ticket, err := svc.IssueRoomTicket(context.Background(), "user-1", "device-1", "room-1")
	if err != nil {
		t.Fatal(err)
	}
	if ticket.Token != "user-1:device-1:room-1" || issuer.calls != 1 {
		t.Fatalf("unexpected ticket=%+v issuer calls=%d", ticket, issuer.calls)
	}
	if repo.owner != "user-1" || repo.deviceID != "device-1" || repo.roomID != "room-1" {
		t.Fatalf("wrong authorization scope: %+v", repo)
	}
}

func TestIssueRoomTicketDoesNotMintForUnauthorizedOrRevokedDevice(t *testing.T) {
	for _, tc := range []struct {
		name string
		repo *fakeDeviceRepository
		want error
	}{
		{name: "not a member", repo: &fakeDeviceRepository{err: domain.ErrForbidden}, want: domain.ErrForbidden},
		{name: "revoked device", repo: &fakeDeviceRepository{device: domain.Device{ID: "device-1", OwnerID: "user-1", RevokedAt: func() *time.Time { now := time.Now(); return &now }()}}, want: domain.ErrDeviceRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &fakeTicketIssuer{}
			_, err := New(tc.repo, issuer).IssueRoomTicket(context.Background(), "user-1", "device-1", "room-1")
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if issuer.calls != 0 {
				t.Fatalf("ticket minted despite denied authorization: calls=%d", issuer.calls)
			}
		})
	}
}

func TestIssueRoomTicketRejectsRepositoryReturningAnotherOwner(t *testing.T) {
	repo := &fakeDeviceRepository{device: domain.Device{ID: "device-1", OwnerID: "different-user"}}
	issuer := &fakeTicketIssuer{}
	_, err := New(repo, issuer).IssueRoomTicket(context.Background(), "user-1", "device-1", "room-1")
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("got %v, want forbidden", err)
	}
	if issuer.calls != 0 {
		t.Fatal("ticket issuer called for non-owned device")
	}
}
