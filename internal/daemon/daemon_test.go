package daemon

import (
	"context"
	"io"
	"bytes"
	"sync"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oorrwullie/fiere/internal/wire"
	"github.com/oorrwullie/fiere/internal/forward"
	"github.com/oorrwullie/fiere/internal/trust"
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

func start(t *testing.T, cfg Config) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3*time.Second):
			t.Error("daemon did not stop")
		}
	})
	wait(t, func() bool {
		_, err := readStatus(cfg)
		return err == nil
	})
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
	_ = conn.SetDeadline(time.Now().Add(5*time.Second))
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
	start(t, b)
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
	type result struct { res Response; err error }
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
	if err != nil { t.Fatal(err) }
	defer app.Close()
	if err := os.Chmod(socket, 0660); err != nil { t.Fatal(err) }
	reflected := filepath.Join(a.RuntimeDir, "peers", forward.PeerDir(trust.Peer{Fingerprint: sb.Local, Name: b.Name}), "echo.sock")
	wait(t, func() bool {
		info, err := os.Lstat(reflected)
		return err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0660
	})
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
				_ = conn.SetDeadline(time.Now().Add(5*time.Second))
				data, err := io.ReadAll(conn)
				if err == nil { _, _ = conn.Write(data) }
			}()
		}
		workers.Wait()
		serverDone <- nil
	}()
	results := make(chan error, 2)
	for i := range 2 {
		go func() {
			conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: reflected, Net: "unix"})
			if err != nil { results <- err; return }
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5*time.Second))
			want := bytes.Repeat([]byte{byte(i), 0xff, 0x01}, 10000)
			if _, err := conn.Write(want); err != nil { results <- err; return }
			if err := conn.CloseWrite(); err != nil { results <- err; return }
			got, err := io.ReadAll(conn)
			if err == nil && !bytes.Equal(got, want) { err = io.ErrUnexpectedEOF }
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil { t.Fatal(err) }
	}
	if err := <-serverDone; err != nil { t.Fatal(err) }
	if err := app.Close(); err != nil { t.Fatal(err) }
	wait(t, func() bool { _, err := os.Lstat(reflected); return os.IsNotExist(err) })
	res, err = admin(b, Request{Action: "forget", Fingerprint: sa.Local})
	if err != nil || res.Error != "" {
		t.Fatalf("forget: %+v, %v", res, err)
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
	if err != nil { t.Fatal(err) }
	sb, err := readStatus(b)
	if err != nil { t.Fatal(err) }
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
