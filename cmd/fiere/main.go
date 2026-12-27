// fiere is the local administrative client.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oorrwullie/fiere/internal/daemon"
	"github.com/oorrwullie/fiere/internal/pairing"
	"github.com/oorrwullie/fiere/internal/peer"
	"github.com/oorrwullie/fiere/internal/wire"
)

func status(runtime string) (daemon.Status, error) {
	var result daemon.Status
	conn, err := net.DialTimeout("unix", filepath.Join(runtime, "status.sock"), 5*time.Second)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	err = wire.Read(conn, &result)
	return result, err
}

func resolve(entries []daemon.Entry, target string, states ...string) (daemon.Entry, error) {
	var match daemon.Entry
	for _, e := range entries {
		eligible := false
		for _, state := range states {
			eligible = eligible || state == e.State
		}
		if !eligible || (target != e.Fingerprint && target != e.Name) {
			continue
		}
		if match.Fingerprint != "" && match.Fingerprint != e.Fingerprint {
			return daemon.Entry{}, errors.New("ambiguous label; use full fingerprint")
		}
		match = e
	}
	if match.Fingerprint == "" {
		return match, errors.New("peer not found; use fiere peers or fingerprint@IPv4:port for manual pairing")
	}
	return match, nil
}

func command(runtime, action, target string) error {
	req := daemon.Request{Action: action}
	if action == "pair" && strings.Contains(target, "@") {
		id, addr, _ := strings.Cut(target, "@")
		parsed, err := netip.ParseAddrPort(addr)
		if !peer.ValidFingerprint(id) || err != nil || !parsed.Addr().Is4() || parsed.Port() == 0 {
			return errors.New("manual pairing requires fingerprint@IPv4:port")
		}
		req.Fingerprint, req.Address = id, parsed.String()
	} else if action != "pair" && peer.ValidFingerprint(target) {
		req.Fingerprint = target
	} else {
		view, err := status(runtime)
		if err != nil {
			return err
		}
		var states []string
		switch action {
		case "pair":
			states = []string{"discovered"}
		case "accept":
			states = []string{"pending"}
		case "forget":
			states = []string{"trusted", "online", "pending"}
		}
		entry, err := resolve(view.Entries, target, states...)
		if err != nil {
			return err
		}
		req.Fingerprint, req.Address = entry.Fingerprint, entry.Address
		if !peer.ValidFingerprint(target) {
			fmt.Fprintf(os.Stderr, "%s %s (%s)? Type yes to confirm: ", action, entry.Name, entry.Fingerprint)
			answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil || strings.TrimSpace(answer) != "yes" {
				return errors.New("cancelled")
			}
		}
	}
	conn, err := net.DialTimeout("unix", filepath.Join(runtime, "control.sock"), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(pairing.Timeout + 2*pairing.HandshakeTimeout))
	if action == "pair" {
		fmt.Fprintf(os.Stderr, "Pairing with %s; waiting for remote acceptance...\n", req.Fingerprint)
	}
	if err := wire.Write(conn, req); err != nil {
		return err
	}
	var res daemon.Response
	if err := wire.Read(conn, &res); err != nil {
		return err
	}
	if res.Error != "" {
		return errors.New(res.Error)
	}
	switch action {
	case "pair":
		fmt.Println("Pairing complete.")
	case "accept":
		fmt.Println("Consent recorded; waiting for pairing completion.")
	case "forget":
		fmt.Println("Peer forgotten.")
	}
	return nil
}

func run(runtime string, args []string) error {
	if len(args) == 1 && args[0] == "peers" {
		view, err := status(runtime)
		if err != nil {
			return err
		}
		fmt.Println("Local fingerprint:", view.Local)
		for _, entry := range view.Entries {
			fmt.Printf("%-10s %-20s %s %s\n", entry.State, entry.Name, entry.Fingerprint, entry.Address)
		}
		return nil
	}
	if len(args) == 2 {
		switch args[0] {
		case "pair", "accept", "forget":
			return command(runtime, args[0], args[1])
		}
	}
	return errors.New("usage: fiere [-runtime-dir directory] peers | pair <peer> | accept <peer> | forget <peer>")
}

var version = "0.0.0-dev"

func main() {
	runtime := flag.String("runtime-dir", daemon.DefaultRuntime, "daemon runtime directory")
	printVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *printVersion {
		fmt.Println(version)
		return
	}
	if err := run(*runtime, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
