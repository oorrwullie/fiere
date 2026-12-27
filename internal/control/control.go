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

const (
	snapshotInterval      = 100 * time.Millisecond
	maxSnapshotsPerSecond = 32
)

type session struct {
	conn    *tls.Conn
	ctx     context.Context
	cancel  context.CancelFunc
	address netip.AddrPort
	updates chan struct{}
	remote  []string
}

type Manager struct {
	id        identity.Identity
	port      uint16
	store     *trust.Store
	inventory *discovery.Inventory
	mu        sync.Mutex
	local     []string
	sessions  map[string]*session
	dialing   map[string]bool
	changes   chan struct{}
}

func New(id identity.Identity, port uint16, store *trust.Store, inventory *discovery.Inventory) *Manager {
	return &Manager{id: id, port: port, store: store, inventory: inventory,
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
		m.drop(id, s)
	}
}

func (m *Manager) register(id string, conn *tls.Conn, port uint16) (*session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if port == 0 || !m.store.Contains(id) || m.sessions[id] != nil || len(m.sessions) >= MaxOnline {
		return nil, errors.New("untrusted, duplicate, or capacity-limited control connection")
	}
	source := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if !source.Is4() {
		return nil, errors.New("invalid control locator")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{conn: conn, ctx: ctx, cancel: cancel, address: netip.AddrPortFrom(source, port), updates: make(chan struct{}, 1)}
	m.sessions[id] = s
	m.changed()
	return s, nil
}

func (m *Manager) remove(id string, s *session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[id] == s {
		m.drop(id, s)
	}
}

// drop is called under mu. Cancel the exact session lease before allowing a
// new session for the same fingerprint; old application streams never revive.
func (m *Manager) drop(id string, s *session) {
	s.cancel()
	_ = s.conn.NetConn().Close()
	delete(m.sessions, id)
	m.changed()
}

// Accept is called after a verified TLS handshake and CONTROL preface.
func (m *Manager) Accept(ctx context.Context, conn *tls.Conn, id string, port uint16) error {
	if id >= m.id.Fingerprint {
		return errors.New("wrong control connection direction")
	}
	s, err := m.register(id, conn, port)
	if err != nil {
		return err
	}
	defer m.remove(id, s)
	if err := wire.Write(conn, wire.Message{Type: "CONTROL_OK", Port: m.port}); err != nil {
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
	stop := context.AfterFunc(ctx, func() { s.conn.NetConn().Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := wire.Write(s.conn, wire.Message{Type: "ENDPOINTS", Endpoints: m.Local()}); err != nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-s.updates:
				timer := time.NewTimer(snapshotInterval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
	}()
	defer func() { cancel(); s.conn.NetConn().Close(); <-done }()
	window := time.Now()
	count := 0
	for {
		var msg wire.Message
		if err := wire.ReadIdle(s.conn, 5*time.Second, &msg); err != nil {
			return err
		}
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window, count = now, 0
		}
		count++
		if count > maxSnapshotsPerSecond {
			return errors.New("endpoint snapshot rate exceeded")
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

func (m *Manager) dial(ctx context.Context, id string, address netip.AddrPort) bool {
	cfg, err := transport.Client(m.id, id)
	if err != nil {
		return false
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3}}).DialContext(hctx, "tcp", address.String())
	if err != nil {
		return false
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.HandshakeContext(hctx); err != nil {
		return false
	}
	if !m.store.Contains(id) || wire.Write(conn, wire.Message{Type: "CONTROL", Port: m.port}) != nil {
		return false
	}
	var response wire.Message
	if wire.Read(conn, &response) != nil || response.Type != "CONTROL_OK" ||
		response.Name != "" || response.Port == 0 || response.Endpoint != "" || len(response.Endpoints) != 0 {
		return false
	}
	s, err := m.register(id, conn, response.Port)
	if err != nil {
		return false
	}
	defer m.remove(id, s)
	_ = m.exchange(ctx, id, s)
	return true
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
			fallback, _ := netip.ParseAddrPort(p.Address)
			address := locators[p.Fingerprint]
			if !address.IsValid() {
				address = fallback
			}
			if !address.IsValid() {
				continue
			}
			m.mu.Lock()
			pending := 0
			for id := range m.dialing {
				if m.sessions[id] == nil {
					pending++
				}
			}
			if len(m.sessions)+pending >= MaxOnline || m.sessions[p.Fingerprint] != nil || m.dialing[p.Fingerprint] {
				m.mu.Unlock()
				continue
			}
			m.dialing[p.Fingerprint] = true
			m.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { m.mu.Lock(); delete(m.dialing, p.Fingerprint); m.mu.Unlock() }()
				if !m.dial(ctx, p.Fingerprint, address) && fallback.IsValid() && fallback != address && ctx.Err() == nil && m.store.Contains(p.Fingerprint) {
					m.dial(ctx, p.Fingerprint, fallback)
				}
			}()
		}
		// On uncertain trust persistence all previously authorized sessions
		// must also be closed, not merely future ones rejected.
		m.mu.Lock()
		for id, s := range m.sessions {
			if !m.store.Contains(id) {
				m.drop(id, s)
			}
		}
		m.mu.Unlock()
	}
	visit()
	ticker := time.NewTicker(5 * time.Second)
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

// Lease binds authorization to the exact live authenticated control session,
// not merely a fingerprint that might reconnect before cleanup runs.
func (m *Manager) Lease(id string) (context.Context, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[id]; s != nil && m.store.Contains(id) {
		return s.ctx, true
	}
	return nil, false
}

// Target returns the authenticated session's address and lease together.
// Discovery cannot redirect a live session's application connections.
func (m *Manager) Target(id, endpoint string) (netip.AddrPort, context.Context, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	if s == nil || !m.store.Contains(id) || !slices.Contains(s.remote, endpoint) {
		return netip.AddrPort{}, nil, false
	}
	return s.address, s.ctx, true
}
