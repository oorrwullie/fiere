package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oorrwullie/fiere/internal/forward"
	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

func config(t *testing.T, name string) Config {
	t.Helper()
	dir, err := os.MkdirTemp("", "fiere-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	return Config{StateDir: filepath.Join(dir, "state"), RuntimeDir: filepath.Join(dir, "run"), Name: name, Listen: address}
}

func start(t *testing.T, cfg Config) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(3 * time.Second):
				t.Error("daemon did not stop")
			}
		})
	}
	t.Cleanup(stop)
	wait(t, func() bool {
		_, err := readStatus(cfg)
		return err == nil
	})
	return stop
}

func wait(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(9 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not become true")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readStatus(cfg Config) (Status, error) {
	var s Status
	conn, err := net.DialTimeout("unix", filepath.Join(cfg.RuntimeDir, "status.sock"), time.Second)
	if err != nil {
		return s, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	err = wire.Read(conn, &s)
	return s, err
}

func admin(cfg Config, req Request) (Response, error) {
	var res Response
	conn, err := net.DialTimeout("unix", filepath.Join(cfg.RuntimeDir, "control.sock"), time.Second)
	if err != nil {
		return res, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := wire.Write(conn, req); err != nil {
		return res, err
	}
	err = wire.Read(conn, &res)
	return res, err
}

func has(s Status, state, fingerprint string) bool {
	for _, p := range s.Entries {
		if (p.State == state || state == "trusted" && p.State == "online") && p.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

func TestBilateralPairAndForgetOverRealSockets(t *testing.T) {
	a, b := config(t, "gary"), config(t, "terry")
	start(t, a)
	stopB := start(t, b)
	sa, err := readStatus(a)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := readStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []Config{a, b} {
		for name, mode := range map[string]os.FileMode{"control.sock": 0600, "status.sock": 0660} {
			info, err := os.Stat(filepath.Join(cfg.RuntimeDir, name))
			if err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s mode: %v, %v", name, info, err)
			}
		}
	}
	type result struct {
		res Response
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := admin(a, Request{Action: "pair", Fingerprint: sb.Local, Address: b.Listen})
		done <- result{res, err}
	}()
	wait(t, func() bool {
		s, err := readStatus(b)
		return err == nil && has(s, "pending", sa.Local)
	})
	s, err := readStatus(b)
	if err != nil || has(s, "trusted", sa.Local) {
		t.Fatalf("pending peer already trusted: %+v, %v", s, err)
	}
	res, err := admin(b, Request{Action: "accept", Fingerprint: sa.Local})
	if err != nil || res.Error != "" {
		t.Fatalf("accept: %+v, %v", res, err)
	}
	finished := <-done
	if finished.err != nil || finished.res.Error != "" {
		t.Fatalf("pair: %+v, %v", finished.res, finished.err)
	}
	sa2, err := readStatus(a)
	if err != nil || !has(sa2, "trusted", sb.Local) {
		t.Fatalf("initiator lacks trust: %+v, %v", sa2, err)
	}
	sb2, err := readStatus(b)
	if err != nil || !has(sb2, "trusted", sa.Local) {
		t.Fatalf("acceptor lacks trust: %+v, %v", sb2, err)
	}
	// Publish a real native Unix endpoint, wait for reflection, then prove
	// concurrent request/response streams and half-close through independent TLS.
	socket := filepath.Join(b.RuntimeDir, "local", "echo.sock")
	app, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	reflected := filepath.Join(a.RuntimeDir, "peers", forward.PeerDir(trust.Peer{Fingerprint: sb.Local, Name: b.Name}), "echo.sock")
	wait(t, func() bool {
		info, err := os.Lstat(reflected)
		return err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0660
	})
	// An unpaired machine proves possession of its own key but cannot CONNECT.
	unknownState, err := identity.OpenState(filepath.Join(t.TempDir(), "unknown"))
	if err != nil {
		t.Fatal(err)
	}
	defer unknownState.Close()
	unknown, err := unknownState.Load()
	if err != nil {
		t.Fatal(err)
	}
	unknownTLS, err := transport.Client(unknown, sb.Local)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp", b.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	external := tls.Client(raw, unknownTLS)
	_ = external.SetDeadline(time.Now().Add(2 * time.Second))
	if err := external.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := wire.Write(external, wire.Message{Type: "CONNECT", Endpoint: "echo.sock"}); err != nil {
		t.Fatal(err)
	}
	var reply wire.Message
	if err := wire.Read(external, &reply); err == nil {
		t.Fatal("unpaired machine received CONNECT response")
	}
	external.Close()
	var workers sync.WaitGroup
	serverDone := make(chan error, 1)
	go func() {
		for range 2 {
			conn, err := app.AcceptUnix()
			if err != nil {
				serverDone <- err
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				data, err := io.ReadAll(conn)
				if err == nil {
					_, _ = conn.Write(data)
				}
			}()
		}
		workers.Wait()
		serverDone <- nil
	}()
	results := make(chan error, 2)
	for i := range 2 {
		go func() {
			conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: reflected, Net: "unix"})
			if err != nil {
				results <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			want := bytes.Repeat([]byte{byte(i), 0xff, 0x01}, 10000)
			if _, err := conn.Write(want); err != nil {
				results <- err
				return
			}
			if err := conn.CloseWrite(); err != nil {
				results <- err
				return
			}
			got, err := io.ReadAll(conn)
			if err == nil && !bytes.Equal(got, want) {
				err = io.ErrUnexpectedEOF
			}
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { _, err := os.Lstat(reflected); return os.IsNotExist(err) })
	app, err = net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { _, err := os.Lstat(reflected); return err == nil })
	// Revocation must terminate a live application stream, not merely deny
	// future sessions. Keep both ends open after a proven transfer.
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: reflected, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = app.SetDeadline(time.Now().Add(3 * time.Second))
	server, err := app.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write([]byte("active")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "active" {
		t.Fatalf("active transfer: %q, %v", buf, err)
	}
	// Restart a trusted daemon with the application listener still alive.
	// All old streams must die, trust and identity must survive, and native
	// reflection must rebuild without a second pairing.
	stopB()
	if _, err := client.Read(buf); err == nil {
		t.Fatal("stream survived control loss")
	} else if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
		t.Fatal("lost control stream did not close promptly")
	}
	if _, err := server.Read(buf); err == nil {
		t.Fatal("old server stream survived daemon stop")
	}
	client.Close()
	server.Close()
	wait(t, func() bool { _, err := os.Lstat(reflected); return os.IsNotExist(err) })
	start(t, b)
	restarted, err := readStatus(b)
	if err != nil || restarted.Local != sb.Local || !has(restarted, "trusted", sa.Local) {
		t.Fatalf("restart lost identity or trust: %+v, %v", restarted, err)
	}
	wait(t, func() bool {
		info, err := os.Lstat(reflected)
		return err == nil && info.Mode()&os.ModeSocket != 0
	})
	client, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: reflected, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = app.SetDeadline(time.Now().Add(3 * time.Second))
	server, err = app.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write([]byte("active")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "active" {
		t.Fatalf("reconnected transfer: %q, %v", buf, err)
	}
	res, err = admin(b, Request{Action: "forget", Fingerprint: sa.Local})
	if err != nil || res.Error != "" {
		t.Fatalf("forget: %+v, %v", res, err)
	}
	if _, err := client.Read(buf); err == nil {
		t.Fatal("revoked stream still open")
	} else if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
		t.Fatal("revoked stream was not terminated promptly")
	}
	if _, err := server.Read(buf); err == nil {
		t.Fatal("revoked application stream still open")
	} else if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
		t.Fatal("application stream was not terminated promptly")
	}
	wait(t, func() bool { _, err := os.Lstat(reflected); return os.IsNotExist(err) })
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	sb2, err = readStatus(b)
	if err != nil || has(sb2, "trusted", sa.Local) {
		t.Fatalf("revoked key still trusted: %+v, %v", sb2, err)
	}
}

func TestForgottenPendingPairCannotCommit(t *testing.T) {
	a, b := config(t, "gary"), config(t, "terry")
	start(t, a)
	start(t, b)
	sa, err := readStatus(a)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := readStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		res, err := admin(a, Request{Action: "pair", Fingerprint: sb.Local, Address: b.Listen})
		done <- err != nil || res.Error != ""
	}()
	wait(t, func() bool {
		s, err := readStatus(b)
		return err == nil && has(s, "pending", sa.Local)
	})
	res, err := admin(b, Request{Action: "forget", Fingerprint: sa.Local})
	if err != nil || res.Error != "" {
		t.Fatalf("forget: %+v, %v", res, err)
	}
	if !<-done {
		t.Fatal("pair succeeded without acceptance")
	}
	res, err = admin(b, Request{Action: "accept", Fingerprint: sa.Local})
	if err != nil || res.Error == "" {
		t.Fatalf("cancelled pairing accepted: %+v, %v", res, err)
	}
	s, err := readStatus(b)
	if err != nil || has(s, "trusted", sa.Local) || has(s, "pending", sa.Local) {
		t.Fatalf("cancelled pair retained: %+v, %v", s, err)
	}
}

func TestDisconnectedAdminAbandonsPair(t *testing.T) {
	a, b := config(t, "gary"), config(t, "terry")
	start(t, a)
	start(t, b)
	sa, err := readStatus(a)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := readStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", filepath.Join(a.RuntimeDir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := wire.Write(conn, Request{Action: "pair", Fingerprint: sb.Local, Address: b.Listen}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool {
		s, err := readStatus(b)
		return err == nil && has(s, "pending", sa.Local)
	})
	conn.Close()
	wait(t, func() bool {
		s, err := readStatus(b)
		return err == nil && !has(s, "pending", sa.Local) && !has(s, "trusted", sa.Local)
	})
	if res, err := admin(b, Request{Action: "accept", Fingerprint: sa.Local}); err != nil || res.Error == "" {
		t.Fatalf("abandoned pairing still accepted: %+v, %v", res, err)
	}
}

func TestListenerBudgetRejectsOverflowAndRecovers(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 3)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, l, 1, func(_ context.Context, c net.Conn) {
			entered <- struct{}{}
			var b [1]byte
			_, _ = c.Read(b[:])
		})
	}()
	first, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first connection not admitted")
	}
	extra, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := extra.Read(b[:]); err == nil {
		t.Fatal("overflow connection accepted")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("overflow connection not closed promptly")
	}
	first.Close()
	// The first handler may still be unwinding when a new dial arrives.
	deadline := time.Now().Add(time.Second)
	for {
		next, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
			next.Close()
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return
		case <-time.After(20 * time.Millisecond):
			next.Close()
			if time.Now().After(deadline) {
				t.Fatal("listener capacity did not recover")
			}
		}
	}
}

func TestTrustWriteFailureStopsDaemon(t *testing.T) {
	cfg := config(t, "gary")
	state, err := identity.OpenState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := trust.Load(state)
	if err != nil {
		t.Fatal(err)
	}
	p := trust.Peer{Fingerprint: strings.Repeat("a", 64), Name: "terry"}
	if err := s.Add(p); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	wait(t, func() bool {
		view, err := readStatus(cfg)
		return err == nil && has(view, "trusted", p.Fingerprint)
	})
	file := filepath.Join(cfg.StateDir, "known_peers")
	if err := os.Rename(file, file+".backup"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	// The administrative response may be interrupted by immediate shutdown,
	// but the daemon must never report that the revocation succeeded.
	if res, err := admin(cfg, Request{Action: "forget", Fingerprint: p.Fingerprint}); err == nil && res.Error == "" {
		t.Fatal("revocation incorrectly reported success")
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "trust persistence failed") {
			t.Fatalf("unexpected daemon outcome: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not stop promptly after trust write failure")
	}
	if _, err := readStatus(cfg); err == nil {
		t.Fatal("status socket remained reachable after fail-closed shutdown")
	}
}

func TestThreeMachinesHaveIndependentBilateralLinks(t *testing.T) {
	a, b, c := config(t, "gary"), config(t, "terry"), config(t, "third")
	stopA := start(t, a)
	start(t, b)
	start(t, c)
	local := func(cfg Config) string {
		t.Helper()
		s, err := readStatus(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s.Local
	}
	pair := func(from, to Config, fromID, toID string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			res, err := admin(from, Request{Action: "pair", Fingerprint: toID, Address: to.Listen})
			if err == nil && res.Error != "" {
				err = errors.New(res.Error)
			}
			done <- err
		}()
		wait(t, func() bool {
			s, err := readStatus(to)
			return err == nil && has(s, "pending", fromID)
		})
		res, err := admin(to, Request{Action: "accept", Fingerprint: fromID})
		if err != nil || res.Error != "" {
			t.Fatalf("accept: %+v, %v", res, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	aid, bid, cid := local(a), local(b), local(c)
	pair(a, b, aid, bid)
	pair(b, c, bid, cid)
	wait(t, func() bool {
		view, err := readStatus(b)
		return err == nil && has(view, "online", aid) && has(view, "online", cid)
	})
	socket := filepath.Join(c.RuntimeDir, "local", "echo.sock")
	app, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	dir := forward.PeerDir(trust.Peer{Fingerprint: cid, Name: c.Name})
	reflected := filepath.Join(b.RuntimeDir, "peers", dir, "echo.sock")
	wait(t, func() bool {
		_, err := os.Stat(reflected)
		return err == nil
	})
	view, err := readStatus(a)
	if err != nil || has(view, "trusted", cid) {
		t.Fatalf("trust leaked across the intermediate peer: %+v, %v", view, err)
	}
	if _, err := os.Stat(filepath.Join(a.RuntimeDir, "peers", dir)); !os.IsNotExist(err) {
		t.Fatal("third machine was reflected transitively")
	}
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: reflected, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = app.SetDeadline(time.Now().Add(3 * time.Second))
	server, err := app.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	// An unrelated peer's shutdown must not close this already live link.
	stopA()
	if _, err := client.Write([]byte("independent")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("independent"))
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "independent" {
		t.Fatalf("independent B-C link failed: %q, %v", buf, err)
	}
}
