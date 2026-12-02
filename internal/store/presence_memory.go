package store

import (
	"context"
	"sync"
	"time"
)

type memoryPresence struct {
	mu    sync.Mutex
	users map[string]time.Time
}

func NewMemoryPresence() *memoryPresence                                             { return &memoryPresence{users: make(map[string]time.Time)} }
func (m *memoryPresence) Touch(context.Context, string, string, time.Duration) error { return nil }
func (m *memoryPresence) TouchUser(user string) {
	m.mu.Lock()
	m.users[user] = time.Now().Add(90 * time.Second)
	m.mu.Unlock()
}
func (m *memoryPresence) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for user, expires := range m.users {
		if now.After(expires) {
			delete(m.users, user)
		}
	}
	return len(m.users)
}
func (m *memoryPresence) Close() error { return nil }
