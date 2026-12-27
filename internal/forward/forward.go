// Package forward bridges one native Unix stream to one pinned TLS stream.
package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/oorrwullie/fiere/internal/control"
	"github.com/oorrwullie/fiere/internal/endpoints"
	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/wire"
)

const MaxStreams = 32
const oPath = 0x200000 // Linux O_PATH; no third-party syscall package.

type Manager struct {
	id identity.Identity
	control *control.Manager
	local string
	mu sync.Mutex
	active map[net.Conn]string
}

func New(id identity.Identity, control *control.Manager, local string) *Manager {
	return &Manager{id: id, control: control, local: local, active: make(map[net.Conn]string)}
}

// track binds the stream to a control-session lease and the parent lifetime.
// Cancellation closes the application/TLS endpoint even if a new session
// for the same peer appears before reflection reconciliation runs.
func (m *Manager) track(ctx context.Context, id string, conn net.Conn, lease context.Context) (context.Context, func(), bool) {
	m.mu.Lock()
	if len(m.active) >= MaxStreams || lease.Err() != nil {
		m.mu.Unlock()
		return nil, nil, false
	}
	m.active[conn] = id
	m.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	stopLease := context.AfterFunc(lease, cancel)
	stopConn := context.AfterFunc(ctx, func() { closeNow(conn) })
	return ctx, func() {
		stopLease()
		stopConn()
		cancel()
		m.untrack(conn)
	}, true
}

func (m *Manager) untrack(conn net.Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.active, conn)
}

func (m *Manager) Revoke(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for conn, peer := range m.active {
		if peer == id {
			closeNow(conn)
		}
	}
}

func closeNow(conn net.Conn) {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		_ = tlsConn.NetConn().Close()
	} else {
		_ = conn.Close()
	}
}

// dialLocal pins a socket inode through Linux O_PATH|O_NOFOLLOW. Connecting
// through /proc/self/fd refers to that inode, not a replaceable directory
// pathname. A final identity comparison rejects withdrawal/replacement that
// occurred before the connection was established.
func dialLocal(ctx context.Context, dir, endpoint string) (*net.UnixConn, error) {
	if !endpoints.ValidName(endpoint) {
		return nil, errors.New("invalid endpoint name")
	}
	dirfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dirfd)
	fd, err := syscall.Openat(dirfd, endpoint, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK || st.Gid != uint32(os.Getegid()) || st.Mode&0020 == 0 {
		return nil, errors.New("endpoint is not an eligible group socket")
	}
	conn, err := (&net.Dialer{Timeout: 5*time.Second}).DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(filepath.Join(dir, endpoint))
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		conn.Close()
		return nil, errors.New("endpoint withdrawn during connect")
	}
	current := info.Sys().(*syscall.Stat_t)
	if current.Dev != st.Dev || current.Ino != st.Ino || current.Gid != st.Gid || current.Mode&0020 == 0 {
		conn.Close()
		return nil, errors.New("endpoint replaced during connect")
	}
	return conn.(*net.UnixConn), nil
}

// Incoming is dispatched after verified TLS. There is no forwarding until
// authenticated live control trust and point-of-use socket validation pass.
func (m *Manager) Incoming(ctx context.Context, id string, remote *tls.Conn, msg wire.Message) error {
	if msg.Type != "CONNECT" || msg.Name != "" || msg.Port != 0 || len(msg.Endpoints) != 0 ||
		!endpoints.ValidName(msg.Endpoint) || !slices.Contains(m.control.Local(), msg.Endpoint) {
		return errors.New("endpoint or peer unavailable")
	}
	lease, ok := m.control.Lease(id)
	if !ok {
		return errors.New("peer unavailable")
	}
	ctx, release, ok := m.track(ctx, id, remote, lease)
	if !ok {
		return errors.New("stream capacity exceeded or control lost")
	}
	defer release()
	app, err := dialLocal(ctx, m.local, msg.Endpoint)
	if err != nil {
		return err
	}
	defer app.Close()
	if ctx.Err() != nil || lease.Err() != nil || !m.control.Online(id) {
		return errors.New("peer no longer trusted")
	}
	if err := wire.Write(remote, wire.Message{Type: "CONNECT_OK"}); err != nil {
		return err
	}
	_ = remote.SetDeadline(time.Time{})
	return bridge(ctx, app, remote)
}

func (m *Manager) Outgoing(ctx context.Context, id, endpoint string, app *net.UnixConn) error {
	address, lease, ok := m.control.Target(id, endpoint)
	if !ok {
		return errors.New("endpoint or peer unavailable")
	}
	ctx, release, ok := m.track(ctx, id, app, lease)
	if !ok {
		return errors.New("stream capacity exceeded or control lost")
	}
	defer release()
	cfg, err := transport.Client(m.id, id)
	if err != nil {
		return err
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(hctx, "tcp", address.String())
	if err != nil {
		return err
	}
	defer raw.Close()
	stopRaw := context.AfterFunc(ctx, func() { raw.Close() })
	defer stopRaw()
	remote := tls.Client(raw, cfg)
	_ = remote.SetDeadline(time.Now().Add(5*time.Second))
	if err := remote.HandshakeContext(hctx); err != nil {
		return err
	}
	if ctx.Err() != nil || lease.Err() != nil || !m.control.Online(id) {
		return errors.New("peer no longer trusted")
	}
	if err := wire.Write(remote, wire.Message{Type: "CONNECT", Endpoint: endpoint}); err != nil {
		return err
	}
	var res wire.Message
	if err := wire.Read(remote, &res); err != nil {
		return err
	}
	if res.Type != "CONNECT_OK" || res.Name != "" || res.Port != 0 || res.Endpoint != "" || len(res.Endpoints) != 0 {
		return errors.New("CONNECT rejected")
	}
	_ = remote.SetDeadline(time.Time{})
	return bridge(ctx, app, remote)
}

type halfConn interface {
	net.Conn
	CloseWrite() error
}

// EOF half-closes the destination; the reverse direction may continue. An
// actual error or cancellation closes both streams and unblocks both copies.
func bridge(ctx context.Context, a, b halfConn) error {
	closeBoth := func() { closeNow(a); closeNow(b) }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	defer closeBoth()
	done := make(chan error, 2)
	copyHalf := func(dst, src halfConn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = dst.CloseWrite()
		}
		done <- err
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	first := <-done
	if first != nil {
		closeBoth()
	}
	second := <-done
	return errors.Join(first, second)
}
