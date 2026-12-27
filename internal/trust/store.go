// Package trust owns the explicitly approved machine fingerprints.
package trust

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"sort"
	"sync"

	"github.com/oorrwullie/fiere/internal/identity"
	"github.com/oorrwullie/fiere/internal/peer"
)

const MaxPeers = 128

type Peer struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	Address     string `json:"address,omitempty"`
}

type file struct {
	Version int    `json:"version"`
	Peers   []Peer `json:"peers"`
}

type Store struct {
	mu     sync.RWMutex
	state  *identity.State
	peers  map[string]Peer
	failed chan struct{}
}

// Load fails closed on unreadable or invalid trust data.
func Load(state *identity.State) (*Store, error) {
	s := &Store{state: state, peers: make(map[string]Peer), failed: make(chan struct{})}
	data, err := state.ReadKnownPeers()
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF || f.Version != 1 || len(f.Peers) > MaxPeers {
		return nil, errors.New("invalid known_peers file")
	}
	for _, p := range f.Peers {
		if !valid(p) {
			return nil, errors.New("invalid known peer")
		}
		if _, exists := s.peers[p.Fingerprint]; exists {
			return nil, errors.New("duplicate known peer")
		}
		s.peers[p.Fingerprint] = p
	}
	return s, nil
}

func valid(p Peer) bool {
	if !peer.ValidFingerprint(p.Fingerprint) || !peer.ValidName(p.Name) {
		return false
	}
	if p.Address == "" {
		return true
	}
	addr, err := netip.ParseAddrPort(p.Address)
	return err == nil && addr.Addr().Is4() && addr.Port() != 0 && !addr.Addr().IsUnspecified() && !addr.Addr().IsMulticast()
}

// Failed closes on the first uncertain persistence error. The daemon must
// stop, so every active authorization is withdrawn rather than awaiting a scan.
func (s *Store) Failed() <-chan struct{} { return s.failed }

func (s *Store) unavailable() bool {
	select {
	case <-s.failed:
		return true
	default:
		return false
	}
}

func (s *Store) Contains(fingerprint string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.peers[fingerprint]
	return !s.unavailable() && exists
}

func (s *Store) Snapshot() []Peer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.unavailable() {
		return nil
	}
	return snapshot(s.peers)
}

func snapshot(peers map[string]Peer) []Peer {
	result := make([]Peer, 0, len(peers))
	for _, p := range peers {
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Fingerprint < result[j].Fingerprint })
	return result
}

// Add must only be called following explicit consent to the actual TLS peer
// fingerprint. A name is a label and has no effect on key authorization.
func (s *Store) Add(p Peer) error {
	if !valid(p) {
		return errors.New("invalid peer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unavailable() {
		return errors.New("trust store unavailable; restart required")
	}
	if old, ok := s.peers[p.Fingerprint]; ok {
		if old == p {
			return nil
		}
	} else if len(s.peers) >= MaxPeers {
		return errors.New("trust capacity reached")
	}
	next := clone(s.peers)
	next[p.Fingerprint] = p
	return s.save(next)
}

func (s *Store) Forget(fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unavailable() {
		return errors.New("trust store unavailable; restart required")
	}
	if _, exists := s.peers[fingerprint]; !exists {
		return nil
	}
	next := clone(s.peers)
	delete(next, fingerprint)
	return s.save(next)
}

func clone(in map[string]Peer) map[string]Peer {
	out := make(map[string]Peer, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Store) save(next map[string]Peer) error {
	data, err := json.Marshal(file{Version: 1, Peers: snapshot(next)})
	if err != nil {
		return err
	}
	if err := s.state.WriteKnownPeers(data); err != nil {
		// Rename may have succeeded before a directory-sync error. No
		// authorization may rely on uncertain in-memory/disk agreement.
		close(s.failed)
		return err
	}
	s.peers = next
	return nil
}
