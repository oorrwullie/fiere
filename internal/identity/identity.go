// Package identity owns a daemon's persistent Ed25519 machine identity.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const maxFile = 64 * 1024

type Identity struct {
	Certificate tls.Certificate
	Fingerprint string
}

// State owns an exclusive advisory lock on the protected state directory.
// Keep it open for the daemon lifetime. The directory's parent must be trusted.
type State struct {
	dir  *os.File
	path string
}

func OpenState(path string) (*State, error) {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	fail := func(err error) (*State, error) {
		dir.Close()
		return nil, err
	}
	info, err := dir.Stat()
	if err != nil {
		return fail(err)
	}
	if info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fail(errors.New("state directory must be owned by the daemon and mode 0700"))
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(fmt.Errorf("lock state directory: %w", err))
	}
	return &State{dir: dir, path: path}, nil
}

func (s *State) Close() error { return s.dir.Close() }

// Load creates missing initial material, but never replaces a damaged identity.
// A key-only state is recoverable after an interruption before cert publication.
func (s *State) Load() (Identity, error) {
	keyData, keyErr := s.read("identity.key")
	certData, certErr := s.read("identity.crt")
	if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
		return Identity{}, keyErr
	}
	if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
		return Identity{}, certErr
	}
	if errors.Is(keyErr, os.ErrNotExist) {
		if certErr == nil {
			return Identity{}, errors.New("certificate exists without private key")
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return Identity{}, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return Identity{}, err
		}
		keyData = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := s.write("identity.key", keyData); err != nil {
			return Identity{}, err
		}
	}
	block, rest := pem.Decode(keyData)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return Identity{}, errors.New("invalid identity key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Identity{}, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return Identity{}, errors.New("identity key must be Ed25519")
	}
	if errors.Is(certErr, os.ErrNotExist) {
		certData, err = createCert(key)
		if err != nil {
			return Identity{}, err
		}
		if err := s.write("identity.crt", certData); err != nil {
			return Identity{}, err
		}
	}
	pair, err := tls.X509KeyPair(certData, keyData)
	if err != nil {
		return Identity{}, err
	}
	if len(pair.Certificate) != 1 {
		return Identity{}, errors.New("identity must contain exactly one certificate")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Identity{}, err
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return Identity{}, fmt.Errorf("invalid self-signature: %w", err)
	}
	if time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
		return Identity{}, errors.New("identity certificate outside validity period")
	}
	pair.Leaf = cert
	digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return Identity{Certificate: pair, Fingerprint: hex.EncodeToString(digest[:])}, nil
}

func createCert(key ed25519.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	serial.SetBit(serial, 127, 1)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Fiere"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// Only daemon-owned, private regular files are accepted. Nonblocking open
// prevents a FIFO at the path from hanging startup.
func (s *State) read(name string) ([]byte, error) {
	fd, err := syscall.Openat(int(s.dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, fmt.Errorf("%s must be a daemon-owned private regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("%s exceeds size limit", name)
	}
	return data, nil
}

// State is private and exclusively locked; write, fsync, rename, fsync parent.
func (s *State) write(name string, data []byte) error {
	f, err := os.CreateTemp(s.path, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := syscall.Renameat(int(s.dir.Fd()), filepath.Base(f.Name()), int(s.dir.Fd()), name); err != nil {
		return err
	}
	return s.dir.Sync()
}

// ReadKnownPeers reads the protected trust file. A missing file is distinct
// from a damaged file; callers must never interpret corruption as empty trust.
func (s *State) ReadKnownPeers() ([]byte, error) { return s.read("known_peers") }

// WriteKnownPeers atomically replaces protected trust data. The caller must
// serialize mutations and stop using the store on ambiguous durability errors.
func (s *State) WriteKnownPeers(data []byte) error {
	if len(data) > maxFile {
		return errors.New("trust file exceeds size limit")
	}
	return s.write("known_peers", data)
}
