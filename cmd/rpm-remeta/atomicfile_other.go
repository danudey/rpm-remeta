//go:build !linux

package main

import "errors"

// createUnnamed is only implemented on Linux (O_TMPFILE).
func createUnnamed(string) (*pendingFile, error) { return nil, errors.ErrUnsupported }

// useOTmpfile exists for the tests' benefit; O_TMPFILE is never used here.
var useOTmpfile = false
