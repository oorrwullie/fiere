package trust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oorrwullie/fiere/internal/identity"
)

func TestTrustIsExplicitPersistentAndRevocable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	state, err := identity.OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	s, err := Load(state)
	if err != nil {
		t.Fatal(err)
	}
	a := Peer{Fingerprint: strings.Repeat("a", 64), Name: "terry"}
	b := Peer{Fingerprint: strings.Repeat("b", 64), Name: "terry"}
	if s.Contains(a.Fingerprint) {
		t.Fatal("trusted unknown peer")
	}
	if err := s.Add(a); err != nil {
		t.Fatal(err)
	}
	if s.Contains(b.Fingerprint) {
		t.Fatal("name collision granted trust")
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	state, err = identity.OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	s, err = Load(state)
	if err != nil || !s.Contains(a.Fingerprint) || s.Contains(b.Fingerprint) {
		t.Fatalf("trust not restored: %v", err)
	}
	if err := s.Forget(a.Fingerprint); err != nil {
		t.Fatal(err)
	}
	s, err = Load(state)
	if err != nil || s.Contains(a.Fingerprint) {
		t.Fatalf("revocation not restored: %v", err)
	}
	info, err := os.Stat(filepath.Join(path, "known_peers"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("trust file permissions: %v, %v", info, err)
	}
}

func TestCorruptTrustFailsClosed(t *testing.T) {
	state, err := identity.OpenState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	for _, bad := range []string{"broken", `{"version":2,"peers":[]}`, `{"version":1,"peers":[{"fingerprint":"bad","name":"terry"}]}`} {
		if err := state.WriteKnownPeers([]byte(bad)); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(state); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestWriteFailureWithdrawsAllTrustUntilReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	state, err := identity.OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	s, err := Load(state)
	if err != nil {
		t.Fatal(err)
	}
	a := Peer{Fingerprint: strings.Repeat("a", 64), Name: "gary"}
	b := Peer{Fingerprint: strings.Repeat("b", 64), Name: "terry"}
	for _, p := range []Peer{a, b} {
		if err := s.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	// Rename cannot replace a directory with a regular trust file. This
	// reproducibly exercises failed persistence even on root-run test hosts.
	file := filepath.Join(path, "known_peers")
	backup := file + ".backup"
	if err := os.Rename(file, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Forget(a.Fingerprint); err == nil {
		t.Fatal("failed persistence reported as successful revocation")
	}
	select {
	case <-s.Failed():
	default:
		t.Fatal("persistence failure was not reported")
	}
	if s.Contains(a.Fingerprint) || s.Contains(b.Fingerprint) || len(s.Snapshot()) != 0 {
		t.Fatal("store retained authorizations after failed persistence")
	}
	if err := s.Add(b); err == nil {
		t.Fatal("failed store accepted new authorization")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, file); err != nil {
		t.Fatal(err)
	}
	if s.Contains(b.Fingerprint) {
		t.Fatal("repair silently restored authorization in failed store")
	}
	// Only an operator-directed reload of verified durable state is valid.
	reloaded, err := Load(state)
	if err != nil || !reloaded.Contains(a.Fingerprint) || !reloaded.Contains(b.Fingerprint) {
		t.Fatalf("verified durable state not restored: %v", err)
	}
}
