package forward

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/oorrwullie/fiere/internal/control"
	"github.com/oorrwullie/fiere/internal/endpoints"
	"github.com/oorrwullie/fiere/internal/trust"
)

const MaxReflections = 128

// PeerDir is deterministic and human-readable with a fingerprint suffix.
// Reconciliation detects any truncated-fingerprint collision and fails closed.
func PeerDir(p trust.Peer) string {
	name := strings.TrimLeft(p.Name[:min(len(p.Name), 20)], ".")
	if name == "" { name = "peer" }
	return name + "-" + p.Fingerprint[:16]
}

func ownedDir(path string) error {
	if err := os.Mkdir(path, 0750); err == nil {
		if err := os.Chmod(path, 0750); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0750 ||
		st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) {
		return errors.New("unsafe reflection directory")
	}
	return nil
}

// PrepareReflections removes only stale daemon-owned socket entries under
// its protected runtime peers directory. Unexpected entries fail startup.
func PrepareReflections(runtime string) (string, error) {
	root := filepath.Join(runtime, "peers")
	if err := ownedDir(root); err != nil {
		return "", err
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		return "", err
	}
	if len(dirs) > MaxReflections {
		return "", errors.New("too many stale peer directories")
	}
	for _, entry := range dirs {
		path := filepath.Join(root, entry.Name())
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			return "", errors.New("unexpected reflection entry")
		}
		if err := ownedDir(path); err != nil {
			return "", err
		}
		files, err := os.ReadDir(path)
		if err != nil {
			return "", err
		}
		if len(files) > endpoints.MaxEndpoints {
			return "", errors.New("too many stale reflected entries")
		}
		for _, file := range files {
			info, err := file.Info()
			if err != nil {
				return "", err
			}
			if !endpoints.ValidName(file.Name()) || info.Mode()&os.ModeSocket == 0 ||
				info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return "", errors.New("unexpected stale reflection")
			}
			if err := os.Remove(filepath.Join(path, file.Name())); err != nil {
				return "", err
			}
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
	}
	return root, nil
}

type target struct {
	id, name string
}

type reflected struct {
	target target
	listener *net.UnixListener
}

// Reflect reconciles protected listener paths from current remote snapshots.
// One listener accepts many native clients; each accepted client gets an
// independent TLS stream. Neither peer labels nor paths grant trust.
func Reflect(ctx context.Context, root string, channels *control.Manager, store *trust.Store, streams *Manager) error {
	active := make(map[string]reflected)
	slots := make(chan struct{}, MaxStreams)
	var wg sync.WaitGroup
	defer func() {
		for _, r := range active {
			r.listener.Close()
		}
		wg.Wait()
		for path := range active {
			_ = os.Remove(filepath.Dir(path))
		}
	}()
	remove := func(path string, r reflected) {
		r.listener.Close()
		delete(active, path)
		_ = os.Remove(filepath.Dir(path)) // only succeeds when empty
	}
	reconcile := func() {
		streams.CloseOffline()
		remote := channels.Remote()
		desired := make(map[string]target)
		owners := make(map[string]string)
		collisions := make(map[string]bool)
		for _, p := range store.Snapshot() {
			if _, ok := remote[p.Fingerprint]; !ok {
				continue
			}
			dir := PeerDir(p)
			if old, ok := owners[dir]; ok && old != p.Fingerprint {
				collisions[dir] = true
			}
			owners[dir] = p.Fingerprint
		}
		for _, p := range store.Snapshot() {
			dir := PeerDir(p)
			if collisions[dir] {
				continue
			}
			for _, name := range remote[p.Fingerprint] {
				if !endpoints.ValidName(name) {
					continue
				}
				path := filepath.Join(root, dir, name)
				if len(path) <= 107 {
					desired[path] = target{p.Fingerprint, name}
				}
			}
		}
		if len(desired) > MaxReflections {
			clear(desired)
		}
		for path, r := range active {
			if want, ok := desired[path]; !ok || want != r.target {
				remove(path, r)
			}
		}
		for path, want := range desired {
			if _, ok := active[path]; ok {
				continue
			}
			if err := ownedDir(filepath.Dir(path)); err != nil {
				continue
			}
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				continue
			}
			if err := os.Chmod(path, 0660); err != nil {
				l.Close()
				continue
			}
			active[path] = reflected{want, l}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					app, err := l.AcceptUnix()
					if err != nil {
						return
					}
					select {
					case slots <- struct{}{}:
						wg.Add(1)
						go func() {
							defer wg.Done()
							defer func() { <-slots }()
							defer app.Close()
							_ = streams.Outgoing(ctx, want.id, want.name, app)
						}()
					default:
						app.Close()
					}
				}
			}()
		}
	}
	reconcile()
	ticker := time.NewTicker(5*time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-channels.Changed():
			reconcile()
		case <-ticker.C:
			reconcile()
		}
	}
}
