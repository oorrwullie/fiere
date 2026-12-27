package pairing

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

func machine(t *testing.T) (identity.Identity, *trust.Store) {
	t.Helper()
	state, err := identity.OpenState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	id, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	store, err := trust.Load(state)
	if err != nil {
		t.Fatal(err)
	}
	return id, store
}

// Deterministically model a responder that durably records bilateral consent
// but loses its final acknowledgement. The real initiator must not grant
// trust. Repeating the same pin through the real responder recovers both sides.
func TestLostFinalAcknowledgementRequiresRepeatConsent(t *testing.T) {
	a, sa := machine(t)
	b, sb := machine(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().(*net.TCPAddr).AddrPort()
	ma := New(a, "gary", 45872, sa)
	mb := New(b, "terry", addr.Port(), sb)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	serve := func(handle func(*tls.Conn, wire.Message) error) <-chan error {
		done := make(chan error, 1)
		go func() {
			raw, err := l.Accept()
			if err != nil {
				done <- err
				return
			}
			defer raw.Close()
			conn := tls.Server(raw, transport.Server(b))
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if err := conn.HandshakeContext(ctx); err != nil {
				done <- err
				return
			}
			id, err := transport.Fingerprint(conn.ConnectionState())
			if err != nil || id != a.Fingerprint {
				done <- fmt.Errorf("unexpected initiator: %q, %v", id, err)
				return
			}
			var msg wire.Message
			if err := wire.Read(conn, &msg); err != nil {
				done <- err
				return
			}
			done <- handle(conn, msg)
		}()
		return done
	}
	lost := serve(func(conn *tls.Conn, msg wire.Message) error {
		if msg.Type != "PAIR" || msg.Name != "gary" || msg.Port != 45872 {
			return fmt.Errorf("unexpected PAIR: %+v", msg)
		}
		if err := wire.Write(conn, wire.Message{Type: "PAIR_WAIT", Name: "terry", Port: addr.Port()}); err != nil {
			return err
		}
		if err := wire.Write(conn, wire.Message{Type: "PAIR_ACCEPTED"}); err != nil {
			return err
		}
		var confirm wire.Message
		if err := wire.Read(conn, &confirm); err != nil {
			return err
		}
		if confirm.Type != "PAIR_CONFIRM" {
			return fmt.Errorf("unexpected confirmation: %+v", confirm)
		}
		// The fixture represents the exact persisted state after the real
		// responder commits and before PAIR_DONE is delivered.
		return sb.Add(trust.Peer{Fingerprint: a.Fingerprint, Name: "gary", Address: netip.AddrPortFrom(addr.Addr(), msg.Port).String()})
	})
	if err := ma.Pair(ctx, b.Fingerprint, addr); err == nil {
		t.Fatal("initiator granted trust without final acknowledgement")
	}
	if err := <-lost; err != nil {
		t.Fatal(err)
	}
	if sa.Contains(b.Fingerprint) || !sb.Contains(a.Fingerprint) {
		t.Fatal("incorrect asymmetric recovery state")
	}
	retry := serve(func(conn *tls.Conn, msg wire.Message) error { return mb.Handle(ctx, conn, msg) })
	initiated := make(chan error, 1)
	go func() { initiated <- ma.Pair(ctx, b.Fingerprint, addr) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for len(mb.Pending()) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("retry did not reach pending state")
		case <-ticker.C:
		}
	}
	if sa.Contains(b.Fingerprint) {
		t.Fatal("retry granted trust before fresh consent")
	}
	if err := mb.Accept(a.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := <-initiated; err != nil {
		t.Fatal(err)
	}
	if err := <-retry; err != nil {
		t.Fatal(err)
	}
	if !sa.Contains(b.Fingerprint) || !sb.Contains(a.Fingerprint) {
		t.Fatal("retry did not establish bilateral trust")
	}
}

func TestPendingBudgetRecovers(t *testing.T) {
	id, store := machine(t)
	m := New(id, "gary", 45872, store)
	var attempts []*attempt
	for i := range MaxPending {
		a, err := m.begin(context.Background(), fmt.Sprintf("%064x", i), "other", true)
		if err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, a)
		defer m.finish(fmt.Sprintf("%064x", i), a)
	}
	extra := fmt.Sprintf("%064x", MaxPending)
	if _, err := m.begin(context.Background(), extra, "other", true); err == nil {
		t.Fatal("pairing capacity exceeded")
	}
	m.finish(fmt.Sprintf("%064x", 0), attempts[0])
	a, err := m.begin(context.Background(), extra, "other", true)
	if err != nil {
		t.Fatal("pairing capacity did not recover:", err)
	}
	m.finish(extra, a)
}
