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

	"github.com/oorrwullie/fiere/internal/identity"
)

const version = "0.0.0-dev"

func run(ctx context.Context, stateDir string) error {
	state, err := identity.OpenState(stateDir)
	if err != nil {
		return err
	}
	defer state.Close()
	id, err := state.Load()
	if err != nil {
		return err
	}
	log.Printf("Fiere identity ready: %s", id.Fingerprint)
	<-ctx.Done()
	return nil
}

func main() {
	stateDir := flag.String("state-dir", "/var/lib/fiere", "private daemon state directory")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *stateDir); err != nil {
		log.Fatal(err)
	}
}
