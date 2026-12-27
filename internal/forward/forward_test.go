package forward

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedUnixConnectRejectsSymbolicLink(t *testing.T) {
	dir, err := os.MkdirTemp("", "fiere-forward-")
	if err != nil { t.Fatal(err) }
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "app.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	if err := os.Chmod(path, 0660); err != nil { t.Fatal(err) }
	if err := os.Symlink(path, filepath.Join(dir, "unsafe.sock")); err != nil { t.Fatal(err) }
	if conn, err := dialLocal(context.Background(), dir, "unsafe.sock"); err == nil {
		conn.Close()
		t.Fatal("symbolic link was followed")
	}
	conn, err := dialLocal(context.Background(), dir, "app.sock")
	if err != nil { t.Fatal(err) }
	conn.Close()
}
