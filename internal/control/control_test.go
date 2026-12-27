package control

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/oorrwullie/fiere/internal/discovery"
	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

func machine(t *testing.T) (identity.Identity, *trust.Store) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fiere-control-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	state, err := identity.OpenState(filepath.Join(dir, "state"))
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

func eventually(t *testing.T, fn func() bool) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for !fn() {
		if time.Now().After(until) {
			t.Fatal("control state did not converge")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTrustedControlSnapshotsAndRevocation(t *testing.T) {
	a, sa := machine(t)
	b, sb := machine(t)
	if a.Fingerprint > b.Fingerprint {
		a, b, sa, sb = b, a, sb, sa
	}
	if err := sa.Add(trust.Peer{Fingerprint: b.Fingerprint, Name: "terry"}); err != nil {
		t.Fatal(err)
	}
	if err := sb.Add(trust.Peer{Fingerprint: a.Fingerprint, Name: "gary"}); err != nil {
		t.Fatal(err)
	}
	ma := New(a, 45872, sa, discovery.NewInventory(a.Fingerprint))
	mb := New(b, 45872, sb, discovery.NewInventory(b.Fingerprint))
	ma.UpdateLocal([]string{"alpha.sock"})
	mb.UpdateLocal([]string{"bravo.sock"})
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		raw, err := l.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, transport.Server(b))
		if conn.HandshakeContext(ctx) != nil {
			return
		}
		var msg wire.Message
		if wire.Read(conn, &msg) != nil || msg.Type != "CONTROL" {
			return
		}
		id, err := transport.Fingerprint(conn.ConnectionState())
		if err != nil {
			return
		}
		_ = mb.Accept(ctx, conn, id, msg.Port)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		ma.dial(ctx, b.Fingerprint, l.Addr().(*net.TCPAddr).AddrPort())
	}()
	eventually(t, func() bool {
		return slices.Equal(ma.Remote()[b.Fingerprint], []string{"bravo.sock"}) &&
			slices.Equal(mb.Remote()[a.Fingerprint], []string{"alpha.sock"})
	})
	lease, ok := ma.Lease(b.Fingerprint)
	if !ok || lease.Err() != nil {
		t.Fatal("missing active control lease")
	}
	ma.inventory.Observe(discovery.Announcement{Version: 1, Fingerprint: b.Fingerprint, Name: "spoof", Port: 12345}, netip.MustParseAddr("192.0.2.1"), time.Now())
	address, targetLease, ok := ma.Target(b.Fingerprint, "bravo.sock")
	if !ok || targetLease != lease || address != netip.MustParseAddrPort("127.0.0.1:45872") {
		t.Fatalf("untrusted discovery replaced authenticated locator: %v", address)
	}
	ma.UpdateLocal(nil)
	eventually(t, func() bool {
		names, ok := mb.Remote()[a.Fingerprint]
		return ok && len(names) == 0
	})
	if err := sb.Forget(a.Fingerprint); err != nil {
		t.Fatal(err)
	}
	mb.Revoke(a.Fingerprint)
	eventually(t, func() bool { return len(ma.Remote()) == 0 && len(mb.Remote()) == 0 && lease.Err() != nil })
	for range 2 {
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("session did not end")
		}
	}
}

func TestTrustedSnapshotFloodClosesSession(t *testing.T) {
	a, sa := machine(t)
	b, sb := machine(t)
	if a.Fingerprint > b.Fingerprint {
		a, b, sa, sb = b, a, sb, sa
	}
	if err := sb.Add(trust.Peer{Fingerprint: a.Fingerprint, Name: "gary"}); err != nil {
		t.Fatal(err)
	}
	mb := New(b, 45872, sb, discovery.NewInventory(b.Fingerprint))
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		raw, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, transport.Server(b))
		if err := conn.HandshakeContext(ctx); err != nil {
			done <- err
			return
		}
		var msg wire.Message
		if err := wire.Read(conn, &msg); err != nil {
			done <- err
			return
		}
		id, err := transport.Fingerprint(conn.ConnectionState())
		if err != nil {
			done <- err
			return
		}
		done <- mb.Accept(ctx, conn, id, msg.Port)
	}()
	cfg, err := transport.Client(a, b.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := wire.Write(conn, wire.Message{Type: "CONTROL", Port: 45872}); err != nil {
		t.Fatal(err)
	}
	var reply wire.Message
	if err := wire.Read(conn, &reply); err != nil || reply.Type != "CONTROL_OK" {
		t.Fatalf("no control acknowledgement: %+v, %v", reply, err)
	}
	reply = wire.Message{}
	if err := wire.Read(conn, &reply); err != nil || reply.Type != "ENDPOINTS" {
		t.Fatalf("no initial snapshot: %+v, %v", reply, err)
	}
	lease, ok := mb.Lease(a.Fingerprint)
	if !ok {
		t.Fatal("no online session")
	}
	for range maxSnapshotsPerSecond + 1 {
		if err := wire.Write(conn, wire.Message{Type: "ENDPOINTS"}); err != nil {
			break
		}
	}
	select {
	case err := <-done:
		if err == nil || err.Error() != "endpoint snapshot rate exceeded" {
			t.Fatalf("unexpected flood result: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("snapshot flood did not terminate session")
	}
	if lease.Err() == nil || mb.Online(a.Fingerprint) {
		t.Fatal("flood-limited session remained online")
	}
}
