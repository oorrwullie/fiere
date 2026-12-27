// Package control exchanges bounded full endpoint snapshots between trusted
// machines. The lexicographically lower fingerprint always initiates.
package control

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/oorrwullie/fiere/internal/discovery"
	"github.com/oorrwullie/fiere/internal/endpoints"
	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

const MaxOnline = 16

type session struct {
	conn *tls.Conn
	updates chan struct{}
	remote []string
}

type Manager struct {
	id identity.Identity
	store *trust.Store
	inventory *discovery.Inventory
	mu sync.Mutex
	local []string
	sessions map[string]*session
	dialing map[string]bool
	changes chan struct{}
}

func New(id identity.Identity, store *trust.Store, inventory *discovery.Inventory) *Manager {
	return &Manager{id: id, store: store, inventory: inventory,
		sessions: make(map[string]*session), dialing: make(map[string]bool), changes: make(chan struct{}, 1)}
}

func (m *Manager) UpdateLocal(names []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.Equal(m.local, names) {
		return
	}
	m.local = slices.Clone(names)
	for _, s := range m.sessions {
		select {
		case s.updates <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) Local() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.local)
}

func (m *Manager) Remote() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[string][]string, len(m.sessions))
	for id, s := range m.sessions {
		result[id] = slices.Clone(s.remote)
	}
	return result
}

func (m *Manager) Revoke(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[id]; s != nil {
		s.conn.NetConn().Close()
		delete(m.sessions, id)
		 m.changed()
	}
}

func (m *Manager) register(id string, conn *tls.Conn) (*session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.store.Contains(id) || m.sessions[id] != nil || len(m.sessions) >= MaxOnline {
		return nil, errors.New("untrusted, duplicate, or capacity-limited control connection")
	}
	s := &session{conn: conn, updates: make(chan struct{}, 1)}
	m.sessions[id] = s
	m.changed()
	return s, nil
}

func (m *Manager) remove(id string, s *session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[id] == s {
		delete(m.sessions, id)
		 m.changed()
	}
}

// Accept is called after a verified TLS handshake and CONTROL preface.
func (m *Manager) Accept(ctx context.Context, conn *tls.Conn, id string) error {
	if id >= m.id.Fingerprint {
		return errors.New("wrong control connection direction")
	}
	s, err := m.register(id, conn)
	if err != nil {
		return err
	}
	defer m.remove(id, s)
	if err := wire.Write(conn, wire.Message{Type: "CONTROL_OK"}); err != nil {
		return err
	}
	return m.exchange(ctx, id, s)
}

func validSnapshot(msg wire.Message) bool {
	if msg.Type != "ENDPOINTS" || msg.Name != "" || msg.Port != 0 || msg.Endpoint != "" || len(msg.Endpoints) > endpoints.MaxEndpoints {
		return false
	}
	for i, name := range msg.Endpoints {
		if !endpoints.ValidName(name) || i > 0 && msg.Endpoints[i-1] >= name {
			return false
		}
	}
	return true
}

func (m *Manager) exchange(ctx context.Context, id string, s *session) error {
	if err := s.conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { s.conn.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = s.conn.SetWriteDeadline(time.Now().Add(5*time.Second))
			if err := wire.Write(s.conn, wire.Message{Type: "ENDPOINTS", Endpoints: m.Local()}); err != nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-s.updates:
			}
		}
	}()
	defer func() { cancel(); s.conn.Close(); <-done }()
	for {
		var msg wire.Message
		if err := wire.Read(s.conn, &msg); err != nil {
			return err
		}
		if !validSnapshot(msg) {
			return errors.New("invalid endpoint snapshot")
		}
		m.mu.Lock()
		if m.sessions[id] != s || !m.store.Contains(id) {
			m.mu.Unlock()
			return errors.New("peer no longer trusted")
		}
		if !slices.Equal(s.remote, msg.Endpoints) {
			s.remote = msg.Endpoints
			m.changed()
		}
		m.mu.Unlock()
	}
}

func (m *Manager) dial(ctx context.Context, id string, address netip.AddrPort) {
	cfg, err := transport.Client(m.id, id)
	if err != nil {
		return
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{KeepAlive: 30*time.Second}).DialContext(hctx, "tcp", address.String())
	if err != nil {
		return
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(5*time.Second))
	if err := conn.HandshakeContext(hctx); err != nil {
		return
	}
	if !m.store.Contains(id) || wire.Write(conn, wire.Message{Type: "CONTROL"}) != nil {
		return
	}
	var response wire.Message
	if wire.Read(conn, &response) != nil || response.Type != "CONTROL_OK" ||
		response.Name != "" || response.Port != 0 || response.Endpoint != "" || len(response.Endpoints) != 0 {
		return
	}
	s, err := m.register(id, conn)
	if err != nil {
		return
	}
	defer m.remove(id, s)
	_ = m.exchange(ctx, id, s)
}

// Run retries trusted peers from the latest untrusted discovery locator, with
// the explicitly paired address as fallback. It does not dial unknown peers.
func (m *Manager) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	visit := func() {
		locators := make(map[string]netip.AddrPort)
		for _, p := range m.inventory.Snapshot(time.Now()) {
			locators[p.Fingerprint] = p.Address
		}
		for _, p := range m.store.Snapshot() {
			if m.id.Fingerprint >= p.Fingerprint {
				continue
			}
			address := locators[p.Fingerprint]
			if !address.IsValid() {
				address, _ = netip.ParseAddrPort(p.Address)
			}
			if !address.IsValid() {
				continue
			}
			m.mu.Lock()
			if len(m.sessions)+len(m.dialing) >= MaxOnline || m.sessions[p.Fingerprint] != nil || m.dialing[p.Fingerprint] {
				m.mu.Unlock()
				continue
			}
			m.dialing[p.Fingerprint] = true
			m.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { m.mu.Lock(); delete(m.dialing, p.Fingerprint); m.mu.Unlock() }()
				m.dial(ctx, p.Fingerprint, address)
			}()
		}
		// On uncertain trust persistence all previously authorized sessions
		// must also be closed, not merely future ones rejected.
		m.mu.Lock()
		for id, s := range m.sessions {
			if !m.store.Contains(id) {
				s.conn.NetConn().Close()
				delete(m.sessions, id)
		 m.changed()
			}
		}
		m.mu.Unlock()
	}
	visit()
	ticker := time.NewTicker(5*time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			visit()
		}
	}
}

// Changed is coalesced notification that the authoritative remote snapshot changed.
func (m *Manager) Changed() <-chan struct{} { return m.changes }

func (m *Manager) changed() {
	select {
	case m.changes <- struct{}{}:
	default:
	}
}

func (m *Manager) Online(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id] != nil && m.store.Contains(id)
}

// Target requires a live trusted control session and an advertised endpoint.
// The selected address remains untrusted until the independent TLS pin check.
func (m *Manager) Target(id, endpoint string) (netip.AddrPort, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	if s == nil || !m.store.Contains(id) || !slices.Contains(s.remote, endpoint) {
		return netip.AddrPort{}, false
	}
	for _, p := range m.inventory.Snapshot(time.Now()) {
		if p.Fingerprint == id {
			return p.Address, true
		}
	}
	for _, p := range m.store.Snapshot() {
		if p.Fingerprint == id {
			addr, err := netip.ParseAddrPort(p.Address)
			return addr, err == nil
		}
	}
	return netip.AddrPort{}, false
}
