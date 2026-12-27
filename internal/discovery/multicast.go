package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Listen joins a single IPv4 interface explicitly. The socket sends multicast
// on that interface with TTL 1; loopback delivery is enabled for same-host
// development and the inventory ignores our own fingerprint.
func Listen(iface *net.Interface, port int) (*net.UDPConn, error) {
	if iface == nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid multicast interface or port")
	}
	group := &net.UDPAddr{IP: net.ParseIP(Group), Port: port}
	conn, err := net.ListenMulticastUDP("udp4", iface, group)
	if err != nil {
		return nil, err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptIPMreqn(int(fd), syscall.IPPROTO_IP,
			syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Ifindex: int32(iface.Index)})
		if sockErr == nil {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
		}
		if sockErr == nil {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
		}
	})
	if err != nil || sockErr != nil {
		conn.Close()
		return nil, errors.Join(err, sockErr)
	}
	return conn, nil
}

// Run owns the socket until cancellation or failure. It sends a startup
// request, periodic announcements and rate-limited replies. The inventory
// holds bounded locators; discovery is never a trust decision.
func Run(ctx context.Context, conn *net.UDPConn, destination netip.AddrPort, local Announcement, inventory *Inventory) error {
	defer conn.Close()
	local.Request = false
	announcement, err := local.Encode()
	if err != nil {
		return err
	}
	local.Request = true
	request, err := local.Encode()
	if err != nil {
		return err
	}
	if _, err := conn.WriteToUDPAddrPort(request, destination); err != nil {
		return fmt.Errorf("announce discovery: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		conn.Close()
	}()
	defer wg.Wait()
	// Closing on exit must happen before waiting for the cancellation watcher.
	defer cancel()

	ticker := time.NewTicker(Interval)
	defer ticker.Stop()
	sendErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := conn.WriteToUDPAddrPort(announcement, destination); err != nil {
					select {
					case sendErr <- err:
					default:
					}
					cancel()
					return
				}
			}
		}
	}()
	var lastReply time.Time
	buf := make([]byte, MaxPacket+1)
	for {
		n, source, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case err := <-sendErr:
				return err
			default:
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		a, err := Decode(buf[:n])
		now := time.Now()
		if err != nil || !inventory.Observe(a, source.Addr(), now) {
			continue
		}
		if a.Request && now.Sub(lastReply) >= time.Second {
			lastReply = now
			// Multicast a reply so two local sockets sharing a port also see it.
			// Rate limit avoids amplification from repeated forged requests.
			if _, err := conn.WriteToUDPAddrPort(announcement, destination); err != nil && ctx.Err() == nil {
				return err
			}
		}
	}
}
