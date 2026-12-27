package forward

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPinnedUnixConnectRejectsSymbolicLink(t *testing.T) {
	dir, err := os.MkdirTemp("", "fiere-forward-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "app.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(dir, "unsafe.sock")); err != nil {
		t.Fatal(err)
	}
	if conn, err := dialLocal(context.Background(), dir, "unsafe.sock"); err == nil {
		conn.Close()
		t.Fatal("symbolic link was followed")
	}
	conn, err := dialLocal(context.Background(), dir, "app.sock")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// Deterministically replace the pathname after taking the O_PATH descriptor.
// The replacement must not be connected, even if it is an otherwise eligible
// group socket. The old inode may receive a connection but no application data.
func TestPinnedDescriptorRejectsPathReplacement(t *testing.T) {
	dir, err := os.MkdirTemp("", "fiere-pin-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "app.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	old.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := os.Rename(path, filepath.Join(dir, "old.sock")); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if conn, err := dialPinned(context.Background(), fd, path); err == nil {
		conn.Close()
		t.Fatal("replaced endpoint was authorized")
	}
	_ = replacement.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if conn, err := replacement.AcceptUnix(); err == nil {
		conn.Close()
		t.Fatal("connection was redirected to replacement inode")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("unexpected accept error: %v", err)
	}
}

func TestStreamBudgetRecoversAndLeaseCancellationCloses(t *testing.T) {
	m := &Manager{slots: make(chan struct{}, MaxStreams)}
	lease, cancel := context.WithCancel(context.Background())
	defer cancel()
	var releases []func()
	var others []net.Conn
	defer func() {
		for _, release := range releases {
			release()
		}
		for _, c := range others {
			c.Close()
		}
	}()
	for range MaxStreams {
		a, b := net.Pipe()
		_, release, ok := m.track(context.Background(), a, lease)
		if !ok {
			t.Fatal("stream rejected within capacity")
		}
		releases = append(releases, release)
		others = append(others, b)
		t.Cleanup(func() { a.Close() })
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, _, ok := m.track(context.Background(), a, lease); ok {
		t.Fatal("stream capacity exceeded")
	}
	releases[0]()
	releases = releases[1:]
	_, release, ok := m.track(context.Background(), a, lease)
	if !ok {
		t.Fatal("released stream slot was not reusable")
	}
	releases = append(releases, release)
	cancel()
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	if _, err := b.Read(buf[:]); err == nil {
		t.Fatal("lease cancellation left stream open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("lease cancellation did not close stream")
	}
}

func TestMissingEndpointRequestsCoalescedReconciliation(t *testing.T) {
	events := make(chan struct{}, 1)
	m := &Manager{local: t.TempDir(), rescan: events}
	for range 2 {
		if _, err := m.connectLocal(context.Background(), "missing.sock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing endpoint: %v", err)
		}
	}
	select {
	case <-events:
	default:
		t.Fatal("missing endpoint did not request reconciliation")
	}
	if len(events) != 0 {
		t.Fatal("reconciliation requests were not coalesced")
	}
}
