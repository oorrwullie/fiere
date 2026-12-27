// Package endpoints reconciles application-owned Unix socket names.
// The filesystem is authoritative; entries are only advisory until connect.
package endpoints

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	MaxEndpoints = 64
	MaxName      = 32
	maxEntries   = 256
)

func ValidName(name string) bool {
	if len(name) <= 5 || len(name) > MaxName || !strings.HasSuffix(name, ".sock") {
		return false
	}
	stem := strings.TrimSuffix(name, ".sock")
	if stem == "." || stem == ".." || stem[0] == '.' {
		return false
	}
	for _, c := range stem {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Prepare creates/validates the group-accessible sticky setgid local directory.
// The parent runtime directory must be protected from application writers.
func Prepare(runtime string) (string, error) {
	path := filepath.Join(runtime, "local")
	mode := os.FileMode(0770) | os.ModeSetgid | os.ModeSticky
	if err := os.Mkdir(path, mode); err == nil {
		if err := os.Chmod(path, mode); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&(os.ModePerm|os.ModeSetgid|os.ModeSticky) != mode ||
		st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) {
		return "", errors.New("local socket directory must be daemon-owned and mode 3770")
	}
	return path, nil
}

// Scan is bounded even if an application floods the publication directory.
// An excessive directory or catalog fails closed instead of publishing an
// arbitrary subset based on directory iteration order.
func Scan(path string) ([]string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()
	entries, err := dir.ReadDir(maxEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > maxEntries {
		return nil, errors.New("publication directory capacity exceeded")
	}
	names := make([]string, 0)
	for _, entry := range entries {
		if !ValidName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0020 == 0 ||
			info.Sys().(*syscall.Stat_t).Gid != uint32(os.Getegid()) ||
			info.Sys().(*syscall.Stat_t).Nlink != 1 {
			continue
		}
		names = append(names, entry.Name())
		if len(names) > MaxEndpoints {
			return nil, errors.New("published endpoint capacity exceeded")
		}
	}
	sort.Strings(names)
	return names, nil
}

// Watch installs inotify before the initial scan, then reconciles on events
// (including overflow and explicit reconciliation requests) and every minute.
// The event queue is shared with forwarding. It never deletes application sockets.
func Watch(ctx context.Context, path string, events chan struct{}, update func([]string)) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify")
	defer f.Close()
	if _, err := syscall.InotifyAddWatch(fd, path,
		syscall.IN_CREATE|syscall.IN_DELETE|syscall.IN_MOVED_FROM|syscall.IN_MOVED_TO|
			syscall.IN_ATTRIB|syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	readErr := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for {
			_, err := f.Read(buf)
			if err != nil {
				readErr <- err
				return
			}
			select {
			case events <- struct{}{}:
			default:
			}
		}
	}()
	defer func() {
		cancel()
		f.Close()
		<-done
	}()
	reconcile := func() {
		names, err := Scan(path)
		if err != nil {
			update(nil)
		} else {
			update(names)
		}
	}
	reconcile()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			update(nil)
			return nil
		case err := <-readErr:
			update(nil)
			if ctx.Err() != nil {
				return nil
			}
			return err
		case <-events:
			// Coalesce bursts before scanning the group-writable directory.
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				update(nil)
				return nil
			case <-timer.C:
			}
			reconcile()
		case <-ticker.C:
			reconcile()
		}
	}
}
