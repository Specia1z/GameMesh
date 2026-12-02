package store

import (
	"context"
	"errors"
	"testing"
)

func TestRoomAllocationIsolationAndPassword(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer m.Close()
	if e := m.UpsertGame(ctx, Game{ID: "test", Name: "Test", MaxMembers: 4, Enabled: true}); e != nil {
		t.Fatal(e)
	}
	hash, _ := HashPassword("good-password-123")
	host, e := m.CreateUser(ctx, "host@example.test", "Host", hash, "player")
	if e != nil {
		t.Fatal(e)
	}
	guest, e := m.CreateUser(ctx, "guest@example.test", "Guest", hash, "player")
	if e != nil {
		t.Fatal(e)
	}
	room, e := m.CreateRoom(ctx, host.ID, "test", "same subnet", "local", 4, "room-secret")
	if e != nil {
		t.Fatal(e)
	}
	if room.Network != "100.64.0.0/24" || room.MyIP != "100.64.0.1" {
		t.Fatalf("host network assignment unexpected: %+v", room)
	}
	if _, e = m.JoinRoom(ctx, guest.ID, room.ID, "wrong"); e != ErrForbidden {
		t.Fatalf("wrong password should fail, got %v", e)
	}
	joined, e := m.JoinRoom(ctx, guest.ID, room.ID, "room-secret")
	if e != nil {
		t.Fatal(e)
	}
	if joined.MyIP != "100.64.0.2" || joined.Players != 2 || !joined.Joined {
		t.Fatalf("guest assignment unexpected: %+v", joined)
	}
	room2, e := m.CreateRoom(ctx, guest.ID, "test", "isolated", "local", 4, "")
	if e != nil {
		t.Fatal(e)
	}
	if room2.Network == room.Network {
		t.Fatalf("rooms must have isolated subnets: %s", room2.Network)
	}
}

func TestRoomPoolExhaustionFailsClosed(t *testing.T) {
	m := NewMemory()
	defer m.Close()
	ctx := context.Background()
	if err := m.UpsertGame(ctx, Game{ID: "test", Name: "Test", MaxMembers: 2, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	hash, err := HashPassword("pool-test-password")
	if err != nil {
		t.Fatal(err)
	}
	u, err := m.CreateUser(ctx, "pool@example.test", "Pool", hash, "player")
	if err != nil {
		t.Fatal(err)
	}
	// The sequence is persisted adapter state; set it to the first exhausted ordinal.
	m.mu.Lock()
	m.nextNetwork = (1 << 14) + 1
	m.mu.Unlock()
	if _, err := m.CreateRoom(ctx, u.ID, "test", "exhausted", "local", 2, ""); !errors.Is(err, ErrFull) {
		t.Fatalf("expected room allocation exhaustion to fail closed; got %v", err)
	}
}
