// fiered is the foreground Fiere daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/oorrwullie/fiere/internal/daemon"
	"github.com/oorrwullie/fiere/internal/discovery"
)

const version = "0.0.0-dev"

func main() {
	hostname, err := os.Hostname()
	if err != nil {
		log.Fatal(err)
	}
	stateDir := flag.String("state-dir", "/var/lib/fiere", "private daemon state directory")
	runtimeDir := flag.String("runtime-dir", daemon.DefaultRuntime, "daemon-owned runtime directory")
	name := flag.String("name", hostname, "machine label")
	listen := flag.String("listen", "0.0.0.0:45872", "IPv4 TCP listen address")
	iface := flag.String("interface", "", "discovery interface (default: eligible IPv4 interfaces)")
	discoveryPort := flag.Int("discovery-port", discovery.Port, "UDP discovery port (0 disables discovery)")
	printVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *printVersion {
		fmt.Println(version)
		return
	}
	if os.Geteuid() == 0 {
		log.Fatal("fiered must run as an unprivileged service account")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Start with private socket permissions; the status socket is explicitly widened.
	syscall.Umask(0077)
	if err := daemon.Run(ctx, daemon.Config{StateDir: *stateDir, RuntimeDir: *runtimeDir, Name: *name, Listen: *listen, Interface: *iface, DiscoveryPort: *discoveryPort}); err != nil {
		log.Fatal(err)
	}
}
