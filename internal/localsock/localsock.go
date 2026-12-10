// Package localsock opens the gate's unix sockets and tells who is at the other end: the user
// the kernel reports for a peer, and whether the peer is outside the gate's process tree.
package localsock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// Listen listens on a unix socket at path with the given permission bits. A missing parent
// directory is created 0700; the directory must belong to root or the gate's user and be
// writable by nobody else (a sticky directory only when root's), since whoever can write it can
// replace the socket. A socket file already at path is removed when connecting to it is refused
// (a gate that died left it); anything else there, or a socket that may be in use, is an error.
// The socket is bound in a private directory, given its mode and then renamed into place, so it
// never has a wider mode. Closing the listener removes the file.
func Listen(ctx context.Context, path string, mode fs.FileMode, label string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("%s directory: %w", label, err)
	}
	if err := checkSocketDir(dir); err != nil {
		return nil, fmt.Errorf("%s directory %s: %w", label, dir, err)
	}
	if err := removeStale(ctx, path, label); err != nil {
		return nil, err
	}
	private, err := os.MkdirTemp(dir, ".e")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	defer func() { _ = os.RemoveAll(private) }()
	tmp := filepath.Join(private, "s")
	if len(tmp) > MaxPath {
		return nil, fmt.Errorf("%s %s: the path is too long to bind it under a temporary name; shorten it", label, path)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", tmp)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("%s %s: not a unix listener", label, path)
	}
	ul.SetUnlinkOnClose(false)
	if err := os.Chmod(tmp, mode); err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("%s %s: %w", label, path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("%s %s: %w", label, path, err)
	}
	return &socketListener{UnixListener: ul, path: path}, nil
}

// MaxPath is the longest unix socket path every supported system takes (sun_path is 104
// bytes on darwin, with the terminating NUL).
const MaxPath = 103

// socketListener removes its socket file when it is closed.
type socketListener struct {
	*net.UnixListener
	path string
	once sync.Once
}

func (l *socketListener) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() { _ = os.Remove(l.path) })
	return err
}

// checkSocketDir accepts a directory owned by root or the gate's user that neither its group
// nor others can write, or a sticky one owned by root. A symlink is checked where it leads.
func checkSocketDir(dir string) error {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	if resolved != filepath.Clean(dir) {
		if err := checkDirInfo(fi); err != nil {
			return fmt.Errorf("leads to %s, which %w", resolved, err)
		}
		return nil
	}
	return checkDirInfo(fi)
}

func checkDirInfo(fi fs.FileInfo) error {
	if !fi.IsDir() {
		return errors.New("is not a directory")
	}
	owner := -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		owner = int(st.Uid)
	}
	if owner != 0 && owner != os.Geteuid() {
		return errors.New("is owned by another user; it must be root's or the gate's")
	}
	if fi.Mode().Perm()&0o022 != 0 && (fi.Mode()&fs.ModeSticky == 0 || owner != 0) {
		return errors.New("is writable by its group or others; only a sticky directory owned by root may be")
	}
	return nil
}

// removeStale removes a socket file at path that nothing listens on. Only a refused connection
// means nothing listens; a full backlog (EAGAIN) or a socket this user may not connect to
// (EACCES) may still be in use. Two gates started at the same moment on one path can still race
// here; one path serves one gate.
func removeStale(ctx context.Context, path, label string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", label, path, err)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s %s: is not a socket; not removing it", label, path)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%s %s: in use by another process", label, path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%s %s: cannot tell whether it is in use; not removing it: %w", label, path, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("%s %s: removing the stale socket: %w", label, path, err)
	}
	return nil
}

// PeerCred reads the user ID and process ID of the process at the other end of c; the process
// ID is 0 where the system does not report it.
func PeerCred(c *net.UnixConn) (uid, pid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var credErr error
	if err := raw.Control(func(fd uintptr) { uid, pid, credErr = fdPeerCred(int(fd)) }); err != nil {
		return 0, 0, err
	}
	return uid, pid, credErr
}
