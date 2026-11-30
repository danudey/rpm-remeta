package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	remeta "github.com/danudey/rpm-remeta"
)

// pendingFile is an output file that only appears at its final path once
// commit succeeds. Until then the target directory holds nothing (with
// O_TMPFILE) or only a hidden, randomly named temp file (fallback).
type pendingFile struct {
	*os.File
	path string // final destination
	// place atomically moves the fully written file to path, replacing
	// whatever is there.
	place func(path string) error
	// discard cleans up after a failed write.
	discard func()
}

// createPending prepares a new file that will become path. It lives in
// path's directory so that the final step is a same-filesystem rename.
func createPending(path string) (*pendingFile, error) {
	if p, err := createUnnamed(path); err == nil {
		return p, nil
	}
	// Portable fallback: os.CreateTemp uses O_EXCL, mode 0600 and an
	// unpredictable name.
	f, err := os.CreateTemp(filepath.Dir(path), tempPattern(path))
	if err != nil {
		return nil, err
	}
	return &pendingFile{
		File:    f,
		path:    path,
		place:   func(dst string) error { return os.Rename(f.Name(), dst) },
		discard: func() { f.Close(); os.Remove(f.Name()) },
	}, nil
}

func tempPattern(path string) string { return "." + filepath.Base(path) + ".*.tmp" }

// commit flushes the file to disk and moves it into place, keeping the
// permissions of a file it replaces (0644 for a new file).
func (p *pendingFile) commit() error {
	mode := fs.FileMode(0o644)
	if st, err := os.Stat(p.path); err == nil && st.Mode().IsRegular() {
		mode = st.Mode().Perm()
	}
	if err := p.Chmod(mode); err != nil {
		return err
	}
	if err := p.Sync(); err != nil {
		return err
	}
	if err := p.place(p.path); err != nil {
		return err
	}
	if err := p.Close(); err != nil {
		return err
	}
	// Make the new directory entry durable. Best effort: not every
	// platform supports fsync on a directory.
	if d, err := os.Open(filepath.Dir(p.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// linkIntoPlace gives an anonymous file its final name. link(2) never
// replaces an existing file, so when dst exists the file is linked under
// a random name next to it and renamed over it.
func linkIntoPlace(link func(string) error, dst string) error {
	err := link(dst)
	if !errors.Is(err, fs.ErrExist) {
		return err // nil: dst did not exist and now does
	}
	for range 100 {
		// Pick an unpredictable unused name, then link to it; if another
		// process grabs the name in between, link fails and we retry.
		f, err := os.CreateTemp(filepath.Dir(dst), tempPattern(dst))
		if err != nil {
			return err
		}
		tmp := f.Name()
		f.Close()
		os.Remove(tmp)
		if err := link(tmp); errors.Is(err, fs.ErrExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return err
		}
		return nil
	}
	return errors.New("could not find a free temporary file name")
}

// writeAtomic writes pkg to path such that path either keeps its old
// contents or holds the complete new package, never a partial one.
func writeAtomic(ctx context.Context, path string, pkg *remeta.Package, opts remeta.WriteOptions) (*remeta.WriteResult, error) {
	p, err := createPending(path)
	if err != nil {
		return nil, err
	}
	res, err := pkg.Write(ctx, p, opts)
	if err == nil {
		err = p.commit()
	}
	if err != nil {
		p.discard()
		return nil, err
	}
	return res, nil
}
