// Package pairing implements explicit bilateral TOFU over pinned mutual TLS.
package pairing

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/peer"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

const (
	Timeout          = 90 * time.Second
	HandshakeTimeout = 5 * time.Second
	MaxPending       = 16
)

type attempt struct {
	name     string
	inbound  bool
	approved chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
}

type Manager struct {
	id      identity.Identity
	name    string
	port    uint16
	store   *trust.Store
	mu      sync.Mutex
	pending map[string]*attempt
}

func New(id identity.Identity, name string, port uint16, store *trust.Store) *Manager {
	return &Manager{id: id, name: name, port: port, store: store, pending: make(map[string]*attempt)}
}

func (m *Manager) begin(ctx context.Context, fingerprint, name string, inbound bool) (*attempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil || fingerprint == m.id.Fingerprint || !peer.ValidFingerprint(fingerprint) ||
		len(m.pending) >= MaxPending || m.pending[fingerprint] != nil {
		return nil, errors.New("invalid peer, pairing already active, or pairing capacity reached")
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	a := &attempt{name: name, inbound: inbound, approved: make(chan struct{}), ctx: ctx, cancel: cancel}
	m.pending[fingerprint] = a
	return a, nil
}

func (m *Manager) finish(fingerprint string, a *attempt) {
	a.cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending[fingerprint] == a {
		delete(m.pending, fingerprint)
	}
}

func (m *Manager) Pending() []trust.Peer {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]trust.Peer, 0, len(m.pending))
	for id, a := range m.pending {
		if a.inbound && a.ctx.Err() == nil {
			result = append(result, trust.Peer{Fingerprint: id, Name: a.name})
		}
	}
	return result
}

// Accept is local explicit approval of the actual TLS key, not of a hostname.
func (m *Manager) Accept(fingerprint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.pending[fingerprint]
	if a == nil || !a.inbound || a.ctx.Err() != nil {
		return errors.New("no pending inbound pairing for fingerprint")
	}
	select {
	case <-a.approved:
	default:
		close(a.approved)
	}
	return nil
}

func (m *Manager) Forget(fingerprint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.pending[fingerprint]; a != nil {
		a.cancel()
		delete(m.pending, fingerprint)
	}
	return m.store.Forget(fingerprint)
}

func (m *Manager) commit(fingerprint string, a *attempt, name string, address netip.AddrPort) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending[fingerprint] != a || a.ctx.Err() != nil {
		return errors.New("pairing no longer active")
	}
	return m.store.Add(trust.Peer{Fingerprint: fingerprint, Name: name, Address: address.String()})
}

// Handle processes an inbound PAIR after the TLS/protocol dispatcher.
func (m *Manager) Handle(ctx context.Context, conn *tls.Conn, req wire.Message) error {
	fingerprint, err := transport.Fingerprint(conn.ConnectionState())
	if err != nil {
		return err
	}
	if req.Type != "PAIR" || !peer.ValidName(req.Name) || req.Port == 0 || req.Endpoint != "" || len(req.Endpoints) != 0 {
		return errors.New("invalid PAIR request")
	}
	source := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	address := netip.AddrPortFrom(source, req.Port)
	a, err := m.begin(ctx, fingerprint, req.Name, true)
	if err != nil {
		return err
	}
	defer m.finish(fingerprint, a)
	deadline, _ := a.ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(a.ctx, func() { conn.NetConn().Close() })
	defer stop()
	if err := wire.Write(conn, wire.Message{Type: "PAIR_WAIT", Name: m.name, Port: m.port}); err != nil {
		return err
	}

	// Read concurrently so disconnects abandon pending consent rather than
	// waiting out the entire window. No commit until operator approval AND
	// a valid confirmation over the same authenticated channel.
	received := make(chan error, 1)
	readDone := make(chan struct{})
	defer func() {
		conn.Close()
		<-readDone
	}()
	go func() {
		defer close(readDone)
		var confirm wire.Message
		err := wire.Read(conn, &confirm)
		if err == nil && (confirm.Type != "PAIR_CONFIRM" || confirm.Name != "" || confirm.Port != 0 || confirm.Endpoint != "" || len(confirm.Endpoints) != 0) {
			err = errors.New("invalid pairing confirmation")
		}
		received <- err
	}()
	select {
	case <-a.ctx.Done():
		return a.ctx.Err()
	case <-received:
		return errors.New("peer disconnected or confirmed before consent")
	case <-a.approved:
	}
	if err := wire.Write(conn, wire.Message{Type: "PAIR_ACCEPTED"}); err != nil {
		return err
	}
	select {
	case <-a.ctx.Done():
		return a.ctx.Err()
	case err := <-received:
		if err != nil {
			return err
		}
	}
	if err := m.commit(fingerprint, a, req.Name, address); err != nil {
		return err
	}
	return wire.Write(conn, wire.Message{Type: "PAIR_DONE"})
}

// Pair begins only after the local administrator has explicitly chosen the
// target fingerprint. Through discovery OR manual address, the exact key is
// pinned throughout; the remote operator must then accept this machine.
func (m *Manager) Pair(ctx context.Context, fingerprint string, address netip.AddrPort) error {
	cfg, err := transport.Client(m.id, fingerprint)
	if err != nil {
		return err
	}
	a, err := m.begin(ctx, fingerprint, "", false)
	if err != nil {
		return err
	}
	defer m.finish(fingerprint, a)
	raw, err := (&net.Dialer{Timeout: HandshakeTimeout}).DialContext(a.ctx, "tcp", address.String())
	if err != nil {
		return err
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	stop := context.AfterFunc(a.ctx, func() { conn.NetConn().Close() })
	defer stop()
	hctx, cancel := context.WithTimeout(a.ctx, HandshakeTimeout)
	err = conn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return err
	}
	deadline, _ := a.ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := wire.Write(conn, wire.Message{Type: "PAIR", Name: m.name, Port: m.port}); err != nil {
		return err
	}
	var response wire.Message
	if err := wire.Read(conn, &response); err != nil {
		return err
	}
	if response.Type != "PAIR_WAIT" || !peer.ValidName(response.Name) || response.Port == 0 || response.Endpoint != "" || len(response.Endpoints) != 0 {
		return errors.New("invalid pairing wait response")
	}
	name := response.Name
	address = netip.AddrPortFrom(address.Addr(), response.Port)
	response = wire.Message{}
	if err := wire.Read(conn, &response); err != nil {
		return err
	}
	if response.Type != "PAIR_ACCEPTED" || response.Name != "" || response.Port != 0 || response.Endpoint != "" || len(response.Endpoints) != 0 {
		return errors.New("peer did not accept pairing")
	}
	if err := wire.Write(conn, wire.Message{Type: "PAIR_CONFIRM"}); err != nil {
		return err
	}
	response = wire.Message{}
	if err := wire.Read(conn, &response); err != nil {
		return err
	}
	if response.Type != "PAIR_DONE" || response.Name != "" || response.Port != 0 || response.Endpoint != "" || len(response.Endpoints) != 0 {
		return fmt.Errorf("peer did not complete pairing")
	}
	return m.commit(fingerprint, a, name, address)
}
