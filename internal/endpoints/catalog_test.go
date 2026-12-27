package endpoints

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRealSocketPublicationAndWithdrawal(t *testing.T) {
	root, err := os.MkdirTemp("", "fiere-endpoints-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	path, err := Prepare(root)
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan []string, 16)
	events := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Watch(ctx, path, events, func(names []string) { updates <- names })
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("watcher did not shut down")
		}
	}()
	expect := func(want []string) {
		t.Helper()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case got := <-updates:
				if slices.Equal(got, want) {
					return
				}
			case <-timer.C:
				t.Fatalf("expected publication %v", want)
			}
		}
	}
	expect(nil)
	// A forwarding failure can request a scan even without an inotify event.
	events <- struct{}{}
	expect(nil)
	socket := filepath.Join(path, "service.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(socket, filepath.Join(path, "unsafe.sock")); err != nil {
		t.Fatal(err)
	}
	expect([]string{"service.sock"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	expect(nil)
	if _, err := os.Lstat(filepath.Join(path, "unsafe.sock")); err != nil {
		t.Fatal("watcher removed application entry")
	}
}

func TestPublicationCapacityFailsClosedAndRecovers(t *testing.T) {
	root, err := os.MkdirTemp("", "fiere-limit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	path, err := Prepare(root)
	if err != nil {
		t.Fatal(err)
	}
	var sockets []*net.UnixListener
	defer func() {
		for _, s := range sockets {
			s.Close()
		}
	}()
	for i := range MaxEndpoints + 1 {
		name := filepath.Join(path, fmt.Sprintf("s%03d.sock", i))
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, l)
		if err := os.Chmod(name, 0660); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := Scan(path); err == nil || len(names) != 0 {
		t.Fatal("partial snapshot published after endpoint capacity exceeded")
	}
	sockets[len(sockets)-1].Close()
	if names, err := Scan(path); err != nil || len(names) != MaxEndpoints {
		t.Fatalf("catalog did not recover: %d, %v", len(names), err)
	}
	for i := range maxEntries {
		if err := os.WriteFile(filepath.Join(path, fmt.Sprintf("f%03d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := Scan(path); err == nil || len(names) != 0 {
		t.Fatal("directory entry capacity not enforced")
	}
	// Catalog never removes entries, including files that caused exhaustion.
	for i := range maxEntries {
		if err := os.Remove(filepath.Join(path, fmt.Sprintf("f%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := Scan(path); err != nil || len(names) != MaxEndpoints {
		t.Fatalf("catalog did not recover after directory overflow: %d, %v", len(names), err)
	}
}
