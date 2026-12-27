package discovery

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func packet(id string) Announcement {
	return Announcement{Version: 1, Fingerprint: id, Name: "terry", Port: 45872}
}

func TestDecodeAndBoundInventory(t *testing.T) {
	local := strings.Repeat("f", 64)
	a := packet(strings.Repeat("1", 64))
	data, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil || got != a {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, bad := range [][]byte{nil, make([]byte, MaxPacket+1), append(data, []byte("{}")...),
		[]byte(`{"v":1,"id":"not a fingerprint","name":"terry","port":45872}`)} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("accepted malformed packet")
		}
	}
	now := time.Now()
	source := netip.MustParseAddr("192.0.2.5")
	list := NewInventory(local)
	if list.Observe(packet(local), source, now) {
		t.Fatal("accepted self")
	}
	for i := 0; i < MaxPeers; i++ {
		if !list.Observe(packet(fmt.Sprintf("%064x", i)), source, now) {
			t.Fatal("inventory rejected within capacity")
		}
	}
	if list.Observe(packet(strings.Repeat("e", 64)), source, now) {
		t.Fatal("inventory exceeded capacity")
	}
	snapshot := list.Snapshot(now)
	if len(snapshot) != MaxPeers || snapshot[0].Address != netip.AddrPortFrom(source, 45872) {
		t.Fatalf("unexpected inventory: %d", len(snapshot))
	}
	if len(list.Snapshot(now.Add(Lease))) != 0 {
		t.Fatal("expired peers retained")
	}
	if !list.Observe(a, source, now.Add(Lease)) {
		t.Fatal("expired entries still consume capacity")
	}
}

// Exercise real datagram transport deterministically on loopback. Multicast
// join and TTL defaults are tested separately where interfaces support it.
func TestStartupRequestAndReply(t *testing.T) {
	left, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	a, b := packet(strings.Repeat("a", 64)), packet(strings.Repeat("b", 64))
	ia, ib := NewInventory(a.Fingerprint), NewInventory(b.Fingerprint)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- Run(ctx, left, right.LocalAddr().(*net.UDPAddr).AddrPort(), a, ia) }()
	go func() { errs <- Run(ctx, right, left.LocalAddr().(*net.UDPAddr).AddrPort(), b, ib) }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for len(ia.Snapshot(time.Now())) != 1 || len(ib.Snapshot(time.Now())) != 1 {
		select {
		case err := <-errs:
			t.Fatalf("discovery stopped early: %v", err)
		case <-ctx.Done():
			t.Fatal("machines did not discover one another")
		case <-tick.C:
		}
	}
	cancel()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// Linux socket options are part of the network boundary, not just config.
func TestMulticastSocketScope(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := Listen(iface, Port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var ttl int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		ttl, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil || ttl != 1 {
		t.Fatalf("multicast TTL = %d, error = %v", ttl, sockErr)
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	data, err := packet(strings.Repeat("a", 64)).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDPAddrPort(data, netip.AddrPortFrom(netip.MustParseAddr(Group), Port)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, MaxPacket+1)
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(buf[:n]); err != nil {
		t.Fatal(err)
	}
}
