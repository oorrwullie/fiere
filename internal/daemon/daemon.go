// Package daemon owns listeners and their lifetime.
package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/oorrwullie/fiere/internal/control"
	"github.com/oorrwullie/fiere/internal/discovery"
	"github.com/oorrwullie/fiere/internal/endpoints"
	"github.com/oorrwullie/fiere/internal/forward"
	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/pairing"
	"github.com/oorrwullie/fiere/internal/peer"
	"github.com/oorrwullie/fiere/internal/transport"
	"github.com/oorrwullie/fiere/internal/trust"
	"github.com/oorrwullie/fiere/internal/wire"
)

const DefaultRuntime = "/run/fiere"

type Config struct {
	StateDir      string
	RuntimeDir    string
	Name          string
	Listen        string
	Interface     string
	DiscoveryPort int
}

type Entry struct {
	State       string
	Name        string
	Fingerprint string
	Address     string
}

type Status struct {
	Local   string
	Entries []Entry
}

type Request struct {
	Action      string
	Fingerprint string
	Address     string
}

type Response struct {
	Error string
}

func Run(ctx context.Context, cfg Config) error {
	if !peer.ValidName(cfg.Name) || cfg.DiscoveryPort < 0 || cfg.DiscoveryPort > 65535 {
		return errors.New("invalid machine name or discovery port")
	}
	state, err := identity.OpenState(cfg.StateDir)
	if err != nil {
		return err
	}
	defer state.Close()
	id, err := state.Load()
	if err != nil {
		return err
	}
	store, err := trust.Load(state)
	if err != nil {
		return err
	}
	runtimeDir, err := lockRuntime(cfg.RuntimeDir)
	if err != nil {
		return err
	}
	defer runtimeDir.Close()
	adminSocket, err := localListener(cfg.RuntimeDir, "control.sock", 0600)
	if err != nil {
		return err
	}
	defer adminSocket.Close()
	status, err := localListener(cfg.RuntimeDir, "status.sock", 0660)
	if err != nil {
		return err
	}
	defer status.Close()
	lc := net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3}}
	tcp, err := lc.Listen(ctx, "tcp4", cfg.Listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	inventory := discovery.NewInventory(id.Fingerprint)
	manager := pairing.New(id, cfg.Name, uint16(tcp.Addr().(*net.TCPAddr).Port), store)
	channels := control.New(id, uint16(tcp.Addr().(*net.TCPAddr).Port), store, inventory)
	local, err := endpoints.Prepare(cfg.RuntimeDir)
	if err != nil {
		return err
	}
	reflections, err := forward.PrepareReflections(cfg.RuntimeDir)
	if err != nil {
		return err
	}
	events := make(chan struct{}, 1)
	streams := forward.New(id, channels, local, events)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	errs := make(chan error, 5)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if err := forward.Reflect(ctx, reflections, channels, store, streams); err != nil && ctx.Err() == nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		channels.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		if err := endpoints.Watch(ctx, local, events, channels.UpdateLocal); err != nil && ctx.Err() == nil {
			errs <- err
		}
	}()
	start := func(listener net.Listener, limit int, handle func(context.Context, net.Conn)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serve(ctx, listener, limit, handle); err != nil {
				errs <- err
			}
		}()
	}
	tlsConfig := transport.Server(id)
	start(tcp, 32, func(ctx context.Context, raw net.Conn) {
		conn := tls.Server(raw, tlsConfig)
		hctx, cancel := context.WithTimeout(ctx, pairing.HandshakeTimeout)
		err := conn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			return
		}
		fingerprint, err := transport.Fingerprint(conn.ConnectionState())
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(pairing.HandshakeTimeout))
		var msg wire.Message
		if wire.Read(conn, &msg) != nil {
			return
		}
		switch msg.Type {
		case "PAIR":
			_ = manager.Handle(ctx, conn, msg)
		case "CONNECT":
			_ = streams.Incoming(ctx, fingerprint, conn, msg)
		case "CONTROL":
			if msg.Name == "" && msg.Port != 0 && msg.Endpoint == "" && len(msg.Endpoints) == 0 {
				_ = channels.Accept(ctx, conn, fingerprint, msg.Port)
			}
		}
	})
	start(adminSocket, 16, func(ctx context.Context, conn net.Conn) {
		if !authorizedAdmin(conn) {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(pairing.HandshakeTimeout))
		var req Request
		if err := wire.Read(conn, &req); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(pairing.Timeout + pairing.HandshakeTimeout))
		var err error
		if !peer.ValidFingerprint(req.Fingerprint) {
			err = errors.New("invalid peer fingerprint")
		} else {
			switch req.Action {
			case "accept":
				err = manager.Accept(req.Fingerprint)
			case "forget":
				err = manager.Forget(req.Fingerprint)
				channels.Revoke(req.Fingerprint)
			case "pair":
				addr, parseErr := netip.ParseAddrPort(req.Address)
				if parseErr != nil || !addr.Addr().Is4() || addr.Port() == 0 ||
					addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
					err = errors.New("invalid IPv4 peer address")
				} else {
					err = pairWhileConnected(ctx, conn, manager, req.Fingerprint, addr)
				}
			default:
				err = errors.New("unknown administrative command")
			}
		}
		var res Response
		if err != nil {
			res.Error = err.Error()
		}
		_ = wire.Write(conn, res)
	})
	start(status, 16, func(_ context.Context, conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(pairing.HandshakeTimeout))
		result := Status{Local: id.Fingerprint}
		for _, p := range inventory.Snapshot(time.Now()) {
			result.Entries = append(result.Entries, Entry{State: "discovered", Name: p.Name, Fingerprint: p.Fingerprint, Address: p.Address.String()})
		}
		for _, p := range manager.Pending() {
			result.Entries = append(result.Entries, Entry{State: "pending", Name: p.Name, Fingerprint: p.Fingerprint})
		}
		online := channels.Remote()
		for _, p := range store.Snapshot() {
			state := "trusted"
			if _, ok := online[p.Fingerprint]; ok {
				state = "online"
			}
			result.Entries = append(result.Entries, Entry{State: state, Name: p.Name, Fingerprint: p.Fingerprint, Address: p.Address})
		}
		_ = wire.Write(conn, result)
	})

	if cfg.DiscoveryPort != 0 {
		ifaces, err := interfaces(cfg.Interface)
		if err != nil {
			return err
		}
		destination := netip.AddrPortFrom(netip.MustParseAddr(discovery.Group), uint16(cfg.DiscoveryPort))
		local := discovery.Announcement{Version: 1, Name: cfg.Name, Fingerprint: id.Fingerprint, Port: uint16(tcp.Addr().(*net.TCPAddr).Port)}
		for _, iface := range ifaces {
			conn, err := discovery.Listen(&iface, cfg.DiscoveryPort)
			if err != nil {
				if cfg.Interface != "" {
					return err
				}
				log.Printf("discovery unavailable on %s: %v", iface.Name, err)
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := discovery.Run(ctx, conn, destination, local, inventory); err != nil && ctx.Err() == nil {
					log.Printf("discovery stopped on %s: %v", iface.Name, err)
				}
			}()
		}
	}
	log.Printf("Fiere identity ready: %s; TCP %s", id.Fingerprint, tcp.Addr())
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	case <-store.Failed():
		return errors.New("trust persistence failed; inspect known_peers before restarting")
	}
}

// A local operator disconnect must abandon pending outgoing consent, not
// leave a pairing running after the initiating command has gone away.
func pairWhileConnected(ctx context.Context, conn net.Conn, manager *pairing.Manager, fingerprint string, address netip.AddrPort) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		_, _ = conn.Read(b[:])
		cancel()
	}()
	err := manager.Pair(ctx, fingerprint, address)
	_ = conn.SetReadDeadline(time.Now())
	<-done
	return err
}

func interfaces(name string) ([]net.Interface, error) {
	if name != "" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		return []net.Interface{*iface}, nil
	}
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var eligible []net.Interface
	for _, iface := range all {
		if iface.Flags&(net.FlagUp|net.FlagMulticast) != net.FlagUp|net.FlagMulticast ||
			iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil && prefix.Addr().Is4() {
				eligible = append(eligible, iface)
				break
			}
		}
		if len(eligible) == 8 {
			break
		}
	}
	return eligible, nil
}

// Each listener has a fixed budget and closes all active connections on
// shutdown. Unknown remote clients cannot create unbounded goroutines.
func serve(ctx context.Context, listener net.Listener, limit int, handle func(context.Context, net.Conn)) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	slots := make(chan struct{}, limit)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				handle(ctx, conn)
			}()
		default:
			conn.Close()
		}
	}
}

func lockRuntime(path string) (*os.File, error) {
	if err := os.Mkdir(path, 0750); err == nil {
		if err := os.Chmod(path, 0750); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	info, err := dir.Stat()
	if err != nil {
		dir.Close()
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0750 || st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) {
		dir.Close()
		return nil, errors.New("runtime directory must be owned by daemon user/group and mode 0750")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, fmt.Errorf("lock runtime directory: %w", err)
	}
	return dir, nil
}

func localListener(dir, name string, mode os.FileMode) (*net.UnixListener, error) {
	path := filepath.Join(dir, name)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, errors.New("refusing to remove unexpected runtime entry")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The parent is not writable by the application group; temporarily use
	// process startup umask rather than altering global umask during serving.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Filesystem modes are the first gate; kernel peer credentials independently
// prevent application-group members from using trust administration.
func authorizedAdmin(conn net.Conn) bool {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	return err == nil && sockErr == nil && cred != nil && (cred.Uid == 0 || cred.Uid == uint32(os.Geteuid()))
}
