package access

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ErrChanged is returned when the file on disk is no longer the one that was read.
var ErrChanged = errors.New("the config file changed on disk since it was read; quit and open it again")

// backupTime is the format of the time in a backup's name.
const backupTime = "20060102T150405Z"

// Saved is where a save put the files.
type Saved struct {
	// Path is the file written, with symlinks followed; Backup holds what it held before.
	Path, Backup string
}

// Save replaces the config file at path, which must still hold old, by data. The file old is
// copied to <file>.bak-<UTC time> first, with its mode; data is written to a temporary file in
// the same directory, with the mode and owner of the file it replaces, synced, and renamed over
// it. A symlink at path is followed, so the file it points to is replaced.
func Save(path string, old, data []byte, now time.Time) (*Saved, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", target)
	}
	if err := safeDir(filepath.Dir(target)); err != nil {
		return nil, err
	}
	if err := unchanged(target, old); err != nil {
		return nil, err
	}
	backup := target + ".bak-" + now.UTC().Format(backupTime)
	for i := 1; ; i++ {
		err := writeNew(backup, old, fi)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i > 9 {
			return nil, fmt.Errorf("backup: %w", err)
		}
		backup = fmt.Sprintf("%s.bak-%s-%d", target, now.UTC().Format(backupTime), i)
	}
	if err := replace(target, old, data, fi); err != nil {
		return nil, err
	}
	return &Saved{Path: target, Backup: backup}, nil
}

// Restore writes old back over a file a save wrote data to, if it still holds data.
func Restore(s *Saved, data, old []byte) error {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return err
	}
	return replace(s.Path, data, old, fi)
}

// safeDir refuses, for root, a directory another user owns or may write: that user could swap
// the path while root writes there.
func safeDir(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if uid, _ := owner(fi); uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s belongs to, or is writable by, another user than root: run as the user who owns the config", dir)
	}
	return nil
}

// unchanged checks that the file holds want.
func unchanged(path string, want []byte) error {
	cur, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own config file
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, want) {
		return ErrChanged
	}
	return nil
}

// owner returns the user and group of a file; -1 where the system does not say.
func owner(fi fs.FileInfo) (int, int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

// fitOwner gives a new file the owner of fi, which takes root unless they are the process's own.
func fitOwner(f *os.File, fi fs.FileInfo) error {
	uid, gid := owner(fi)
	if uid < 0 || uid == os.Geteuid() && gid == os.Getegid() {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("cannot give the new file the owner of the old one (%d:%d): %w", uid, gid, err)
	}
	return nil
}

// writeNew creates a file that must not exist, with the mode and owner of fi, and syncs it.
func writeNew(path string, data []byte, fi fs.FileInfo) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm()) //nolint:gosec // G304: next to the operator's config file
	if err != nil {
		return err
	}
	err = errors.Join(f.Chmod(fi.Mode().Perm()), fitOwner(f, fi))
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// replace writes data over path atomically, if path still holds old.
func replace(path string, old, data []byte, fi fs.FileInfo) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	err = errors.Join(tmp.Chmod(fi.Mode().Perm()), fitOwner(tmp, fi))
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// As late as can be: what another editor saved meanwhile is not overwritten.
	if err := unchanged(path, old); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the config file's directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
