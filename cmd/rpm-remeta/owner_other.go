//go:build !unix

package main

import "io/fs"

// fileOwner reports no owner: there is no portable way to keep it.
func fileOwner(fs.FileInfo) (uid, gid int) { return -1, -1 }

// umask returns the usual default; there is no umask here.
func umask() fs.FileMode { return 0o022 }
