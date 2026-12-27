package endpoints

import (
	"context"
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Watch(ctx, path, func(names []string) { updates <- names })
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
