package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// useOTmpfile can be cleared by tests to exercise the fallback.
var useOTmpfile = true

// createUnnamed opens an anonymous file with O_TMPFILE in path's directory.
// It has no directory entry until commit links it in, so a failed or
// interrupted run leaves nothing behind. It fails on filesystems without
// O_TMPFILE support, and the caller falls back to a named temp file.
func createUnnamed(path string) (*pendingFile, error) {
	if !useOTmpfile {
		return nil, errors.ErrUnsupported
	}
	dir := filepath.Dir(path)
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, "(O_TMPFILE)"))
	return &pendingFile{
		File: f,
		path: path,
		place: func(dst string, replace bool) error {
			return linkIntoPlace(func(n string) error { return linkFD(fd, n) }, dst, replace)
		},
		discard: func() { f.Close() }, // the kernel frees the unlinked inode
	}, nil
}

// linkFD gives the anonymous file behind fd the name dst.
func linkFD(fd int, dst string) error {
	// /proc/self/fd works unprivileged; AT_EMPTY_PATH needs
	// CAP_DAC_READ_SEARCH but works without /proc mounted.
	err := unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), unix.AT_FDCWD, dst, unix.AT_SYMLINK_FOLLOW)
	if errors.Is(err, unix.ENOENT) {
		err = unix.Linkat(fd, "", unix.AT_FDCWD, dst, unix.AT_EMPTY_PATH)
	}
	if err != nil {
		return &fs.PathError{Op: "link", Path: dst, Err: err}
	}
	return nil
}

// renameNoReplace renames oldpath to newpath, failing if newpath exists.
func renameNoReplace(oldpath, newpath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		// Filesystem or kernel without RENAME_NOREPLACE.
		return linkRename(oldpath, newpath)
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}
