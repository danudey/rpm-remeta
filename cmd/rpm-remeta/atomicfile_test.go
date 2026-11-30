package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range ents {
		n = append(n, e.Name())
	}
	return n
}

func testPending(t *testing.T, wantUnnamed bool) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.rpm")

	// New file.
	p, err := createPending(dst)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(p, "one")
	if names := dirNames(t, dir); wantUnnamed && len(names) != 0 {
		t.Errorf("O_TMPFILE: directory not empty before commit: %q", names)
	} else if !wantUnnamed && len(names) != 1 {
		t.Errorf("fallback: want one temp file before commit, got %q", names)
	}
	if err := p.commit(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "one" {
		t.Errorf("content = %q", b)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o644 {
		t.Errorf("new file mode = %v", st.Mode().Perm())
	}

	// Replacing an existing file keeps its mode and leaves no temp files.
	os.Chmod(dst, 0o600)
	old, _ := os.Open(dst) // e.g. the input in --in-place mode
	defer old.Close()
	p, err = createPending(dst)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(p, "two")
	if err := p.commit(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "two" {
		t.Errorf("content = %q", b)
	}
	if b, _ := io.ReadAll(old); string(b) != "one" {
		t.Errorf("open handle to old file sees %q", b)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o600 {
		t.Errorf("replaced file mode = %v", st.Mode().Perm())
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Errorf("leftovers: %q", names)
	}

	// A failed write leaves the destination alone and nothing else behind.
	p, err = createPending(dst)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(p, "partial")
	p.discard()
	if b, _ := os.ReadFile(dst); string(b) != "two" {
		t.Errorf("content after discard = %q", b)
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Errorf("leftovers after discard: %q", names)
	}
}

func TestPendingFileOTmpfile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("O_TMPFILE is Linux-only")
	}
	if p, err := createUnnamed(filepath.Join(t.TempDir(), "x")); err != nil {
		t.Skipf("O_TMPFILE unsupported here: %v", err)
	} else {
		p.discard()
	}
	testPending(t, true)
}

func TestPendingFileFallback(t *testing.T) {
	if runtime.GOOS == "linux" {
		useOTmpfile = false
		defer func() { useOTmpfile = true }()
	}
	if _, err := createUnnamed("x"); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("createUnnamed should be disabled: %v", err)
	}
	testPending(t, false)
}
