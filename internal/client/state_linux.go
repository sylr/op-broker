package client

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errLogin = errors.New("private node unavailable: run opb node login for this context")

// lockState reserves one private node for the lifetime of a command. The
// directory itself is the lock, so no additional lock file can be substituted.
func lockState(name string, c Context, create bool) (*os.File, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		base = filepath.Join(home, ".local", "state")
	}
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errors.New("private nodes require an absolute, clean state path")
	}
	key := sha256.Sum256([]byte(strings.Join([]string{name, c.Server, c.Broker, c.TSNet.Hostname}, "\x00")))
	path := filepath.Join(base, "op-broker", fmt.Sprintf("%x", key))
	// Check each parent before creating or trusting anything under it. A
	// foreign user cannot replace entries in a trusted sticky parent like /tmp.
	// A root-owned symlink among the parents (/home -> /var/home on Fedora
	// Atomic) is resolved, and the walk restarts to check its target.
	dir, rest := "/", strings.TrimPrefix(path, "/")
	for hops := 0; rest != ""; {
		var part string
		part, rest, _ = strings.Cut(rest, "/")
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err == nil && info.Mode()&fs.ModeSymlink != 0 && rest != "" && rootOwned(info) {
			if hops++; hops > 8 {
				return nil, fmt.Errorf("too many symlinks above private node directory %s", path)
			}
			target, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return nil, err
			}
			path = filepath.Join(target, rest)
			dir, rest = "/", strings.TrimPrefix(path, "/")
			continue
		}
		if errors.Is(err, fs.ErrNotExist) {
			if !create {
				return nil, errLogin
			}
			if err = os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, err
			}
			info, err = os.Lstat(dir)
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || checkOwner(dir, info) != nil || (info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0) {
			return nil, fmt.Errorf("unsafe private node directory %s", dir)
		}
		if dir == path && !ownerOnly(info) {
			return nil, errors.New("private node directory must be owned by you and mode 0700")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("cannot lock private node state (another command may be running)")
	}
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !ownerOnly(fi) || !fi.IsDir() && (!fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Nlink != 1) {
			return errors.New("unsafe private node state: require owner-only directories and regular files")
		}
		return nil
	})
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func rootOwned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func ownerOnly(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm()&0o077 == 0
}
