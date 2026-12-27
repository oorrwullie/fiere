package identity

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func open(t *testing.T, path string) *State {
	t.Helper()
	s, err := OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func load(t *testing.T, state *State) Identity {
	t.Helper()
	id, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIdentitySurvivesRestartAndInterruptedCertificatePublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := open(t, path)
	first := load(t, s)
	if len(first.Fingerprint) != 64 {
		t.Fatalf("unexpected fingerprint: %q", first.Fingerprint)
	}
	if _, ok := first.Certificate.PrivateKey.(ed25519.PrivateKey); !ok {
		t.Fatal("not an Ed25519 private key")
	}
	for _, name := range []string{"identity.key", "identity.crt"} {
		info, err := os.Stat(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s permissions: %s", name, info.Mode())
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, path)
	if got := load(t, s).Fingerprint; got != first.Fingerprint {
		t.Fatal("identity changed after restart")
	}
	if err := os.Remove(filepath.Join(path, "identity.crt")); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s).Fingerprint; got != first.Fingerprint {
		t.Fatal("key-only recovery changed identity")
	}
}

func TestExclusiveState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := open(t, path)
	other, err := OpenState(path)
	if err == nil {
		other.Close()
		t.Fatal("second daemon obtained state lock")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	open(t, path)
}

func TestCorruptIdentityFailsWithoutReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := open(t, path)
	load(t, s)
	keyPath := filepath.Join(path, "identity.key")
	bad := []byte("not a key")
	if err := os.WriteFile(keyPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("accepted damaged identity")
	}
	got, err := os.ReadFile(keyPath)
	if err != nil || string(got) != string(bad) {
		t.Fatal("damaged key was silently replaced")
	}
}

func TestRejectUnsafeStateAndKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenState(path); err == nil {
		s.Close()
		t.Fatal("accepted public state directory")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenState(link); err == nil {
		s.Close()
		t.Fatal("accepted symlink state")
	}
	s := open(t, path)
	load(t, s)
	key := filepath.Join(path, "identity.key")
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("accepted public key file")
	}
	if err := os.Rename(key, filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "key"), key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("accepted symlink key")
	}
}

func TestCertificateWithoutKeyFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := open(t, path)
	load(t, s)
	key := filepath.Join(path, "identity.key")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("accepted certificate without key")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("missing private key was silently replaced")
	}
}

func TestMismatchedCertificateRejected(t *testing.T) {
	dir := t.TempDir()
	a := open(t, filepath.Join(dir, "a"))
	b := open(t, filepath.Join(dir, "b"))
	load(t, a)
	load(t, b)
	data, err := os.ReadFile(filepath.Join(dir, "b", "identity.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "identity.crt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Load(); err == nil {
		t.Fatal("accepted certificate from different identity")
	}
}
