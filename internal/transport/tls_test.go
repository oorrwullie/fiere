package transport

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/oorrwullie/fiere/internal/identity"
)

func machine(t *testing.T) identity.Identity {
	t.Helper()
	state, err := identity.OpenState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	id, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Handshake over real TCP, not synthetic certificate verification.
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, tls.ConnectionState, error, error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type result struct {
		cs  tls.ConnectionState
		err error
	}
	done := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(conn, server)
		err = tlsConn.HandshakeContext(ctx)
		done <- result{cs: tlsConn.ConnectionState(), err: err}
	}()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := tls.Client(raw, client)
	err = conn.HandshakeContext(ctx)
	// A TLS 1.3 client can finish before it reads the server's rejection of
	// its certificate; both sides' results matter.
	other := <-done
	return other.cs, conn.ConnectionState(), other.err, err
}

func TestMutualTLSAndPinning(t *testing.T) {
	a, b, c := machine(t), machine(t), machine(t)
	client, err := Client(a, b.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	serverCS, clientCS, serr, cerr := handshake(t, Server(b), client)
	if serr != nil || cerr != nil {
		t.Fatalf("handshake: %v / %v", serr, cerr)
	}
	id, err := Fingerprint(serverCS)
	if err != nil || id != a.Fingerprint {
		t.Fatalf("server saw %q: %v", id, err)
	}
	id, err = Fingerprint(clientCS)
	if err != nil || id != b.Fingerprint {
		t.Fatalf("client saw %q: %v", id, err)
	}
	if _, _, _, err := handshake(t, Server(c), client); err == nil {
		t.Fatal("accepted impostor server")
	}
	anonymous := client.Clone()
	anonymous.Certificates = nil
	if _, _, err, _ := handshake(t, Server(b), anonymous); err == nil {
		t.Fatal("server accepted a client without identity")
	}
	legacy := client.Clone()
	legacy.MinVersion, legacy.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if _, _, err, _ := handshake(t, Server(b), legacy); err == nil {
		t.Fatal("server accepted TLS 1.2")
	}
}
