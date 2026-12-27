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
	until := time.Now().Add(3*time.Second)
	for !fn() {
		if time.Now().After(until) {
			t.Fatal("control state did not converge")
		}
		time.Sleep(10*time.Millisecond)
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
		if err != nil { return }
		defer raw.Close()
		conn := tls.Server(raw, transport.Server(b))
		if conn.HandshakeContext(ctx) != nil { return }
		var msg wire.Message
		if wire.Read(conn, &msg) != nil || msg.Type != "CONTROL" { return }
		id, err := transport.Fingerprint(conn.ConnectionState())
		if err != nil { return }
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
