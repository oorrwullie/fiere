// Package discovery maintains an ephemeral, bounded inventory of untrusted
// machine locators. Nothing here grants machine trust.
package discovery

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	Group = "239.255.77.77"
	Port = 45871
	MaxPacket = 512
	MaxPeers = 128
	Interval = 30 * time.Second
	Lease = 3 * Interval
)

type Announcement struct {
	Version int `json:"v"`
	Fingerprint string `json:"id"`
	Name string `json:"name"`
	Port uint16 `json:"port"`
	Request bool `json:"request,omitempty"`
}

func ValidFingerprint(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Names are human-readable labels, not filesystem paths or authority.
func ValidName(value string) bool {
	if len(value) == 0 || len(value) > 63 || value == "." || value == ".." {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func (a Announcement) validate() error {
	if a.Version != 1 || !ValidFingerprint(a.Fingerprint) ||
		!ValidName(a.Name) || a.Port == 0 {
		return errors.New("invalid discovery announcement")
	}
	return nil
}

func (a Announcement) Encode() ([]byte, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(a)
}

func Decode(packet []byte) (Announcement, error) {
	var a Announcement
	if len(packet) == 0 || len(packet) > MaxPacket {
		return a, errors.New("invalid discovery packet size")
	}
	d := json.NewDecoder(bytes.NewReader(packet))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return a, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return a, errors.New("trailing discovery JSON")
	}
	return a, a.validate()
}

type Peer struct {
	Fingerprint string
	Name string
	Address netip.AddrPort
	LastSeen time.Time
}

type Inventory struct {
	mu sync.Mutex
	local string
	peers map[string]Peer
}

func NewInventory(local string) *Inventory {
	return &Inventory{local: local, peers: make(map[string]Peer)}
}

// Observe takes the locator IP from the actual packet source, never from
// a claimed address. A competing claim may disrupt discovery, not trust.
func (i *Inventory) Observe(a Announcement, source netip.Addr, now time.Time) bool {
	source = source.Unmap()
	if a.validate() != nil || a.Fingerprint == i.local || !source.Is4() ||
		source.IsUnspecified() || source.IsMulticast() {
		return false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.prune(now)
	if _, seen := i.peers[a.Fingerprint]; !seen && len(i.peers) >= MaxPeers {
		return false
	}
	i.peers[a.Fingerprint] = Peer{Fingerprint: a.Fingerprint, Name: a.Name,
		Address: netip.AddrPortFrom(source, a.Port), LastSeen: now}
	return true
}

func (i *Inventory) prune(now time.Time) {
	for id, p := range i.peers {
		if now.Sub(p.LastSeen) >= Lease {
			delete(i.peers, id)
		}
	}
}

func (i *Inventory) Snapshot(now time.Time) []Peer {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.prune(now)
	peers := make([]Peer, 0, len(i.peers))
	for _, p := range i.peers {
		peers = append(peers, p)
	}
	sort.Slice(peers, func(a, b int) bool { return peers[a].Fingerprint < peers[b].Fingerprint })
	return peers
}
