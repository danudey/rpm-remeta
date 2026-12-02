package main

// Functional tests for output naming, file safety and input validation.

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	remeta "github.com/danudey/rpm-remeta"
	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

// craft writes a copy of fx, with its headers changed by edit, to dir/name.
// It bypasses the library's validation, like a hostile package would.
func craft(t *testing.T, fx rpmtest.Fixture, dir, name string, edit func(p *remeta.Package)) string {
	t.Helper()
	pkg, f, err := remeta.OpenFile(fx.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	edit(pkg)
	var buf bytes.Buffer
	if _, err := pkg.Write(t.Context(), &buf, remeta.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func setString(t *testing.T, p *remeta.Package, tag remeta.Tag, v string) {
	t.Helper()
	if err := p.Header.SetStrings(tag, remeta.TypeString, v); err != nil {
		t.Fatal(err)
	}
}

// A package whose name or arch contains path components must not choose
// where its default output goes.
func TestCLIDefaultNameTraversal(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tag remeta.Tag
		v   string
	}{
		{remeta.TagArch, "x/../../../../PWNED"},
		{remeta.TagName, "../../escaped"},
		{remeta.TagName, ".hidden"},
		{remeta.TagVersion, "1\x1b[2J"},
		{remeta.TagRelease, "1/2"},
	} {
		in := craft(t, unsignedV4(t), dir, "evil.rpm", func(p *remeta.Package) { setString(t, p, tc.tag, tc.v) })
		fails(t, dir, "use -o", "--summary", "x", in)
		if got := listDir(t, root); len(got) != 1 {
			t.Errorf("%q: wrote outside the input directory: %q", tc.v, got)
		}
		// An explicit -o is fine.
		ok(t, dir, "--summary", "x", "-o", "good.rpm", in)
		os.Remove(filepath.Join(dir, "good.rpm"))
	}
}

// --show prints untrusted header values with control characters escaped.
func TestCLIShowEscapes(t *testing.T) {
	dir := t.TempDir()
	in := craft(t, unsignedV4(t), dir, "esc.rpm", func(p *remeta.Package) {
		setString(t, p, remeta.TagVendor, "evil\x1b]0;pwned\x07vendor")
		setString(t, p, remeta.TagName, "na\x1b[1mme")
	})
	r := ok(t, dir, "--show", in)
	if strings.ContainsAny(r.stdout, "\x1b\x07") {
		t.Errorf("raw control characters in --show output: %q", r.stdout)
	}
	if !strings.Contains(r.stdout, `"evil\x1b]0;pwned\avendor"`) || !strings.Contains(r.stdout, `"na\x1b[1mme-2:1.4.2-3.fx.x86_64"`) {
		t.Errorf("--show output:\n%s", r.stdout)
	}
	r = ok(t, dir, "-o", "out.rpm", "--summary", "s", in)
	if strings.ContainsAny(r.stdout, "\x1b\x07") {
		t.Errorf("raw control characters in output: %q", r.stdout)
	}
}

// Source packages get a .src.rpm (or .nosrc.rpm) default name, so editing
// one never clobbers the binary package next to it.
func TestCLISourcePackageName(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "remeta-fixture-1.4.2-3.fx.x86_64.rpm")
	if err := os.WriteFile(binary, []byte("binary package"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := craft(t, unsignedV4(t), dir, "in.src.rpm", func(p *remeta.Package) {
		p.Header.Delete(remeta.TagSourceRPM)
		p.Header.SetInt32s(remeta.TagSourcePackage, 1)
	})
	ok(t, dir, "-f", "--summary", "edited", src)
	if got := rpmtest.Query(t, filepath.Join(dir, "remeta-fixture-1.4.2-3.fx.src.rpm"), "%{SUMMARY}"); got != "edited" {
		t.Errorf("summary = %q", got)
	}
	if b := mustRead(t, binary); string(b) != "binary package" {
		t.Error("binary package overwritten")
	}

	nosrc := craft(t, unsignedV4(t), dir, "in.nosrc.rpm", func(p *remeta.Package) {
		p.Header.Delete(remeta.TagSourceRPM)
		p.Header.SetInt32s(remeta.TagNoSource, 0)
	})
	ok(t, dir, "--summary", "edited", nosrc)
	if _, err := os.Stat(filepath.Join(dir, "remeta-fixture-1.4.2-3.fx.nosrc.rpm")); err != nil {
		t.Error(err)
	}
}

// --in-place through a symlink rewrites the target and keeps the link.
func TestCLIInPlaceSymlink(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	link := filepath.Join(dir, "link.rpm")
	if err := os.Symlink(filepath.Base(in), link); err != nil {
		t.Fatal(err)
	}
	ok(t, dir, "--in-place", "--summary", "via link", link)
	if l, err := os.Readlink(link); err != nil || l != filepath.Base(in) {
		t.Fatalf("symlink replaced: %q %v", l, err)
	}
	if got := rpmtest.Query(t, in, "%{SUMMARY}"); got != "via link" {
		t.Errorf("target summary = %q", got)
	}
}

// New files never get wider permissions than the input, and honour the
// umask; --in-place keeps the mode.
func TestCLIOutputMode(t *testing.T) {
	old := unix.Umask(0o022)
	defer unix.Umask(old)
	for _, tc := range []struct {
		in, umask, want os.FileMode
	}{
		{0o600, 0o077, 0o600},
		{0o600, 0o022, 0o600},
		{0o644, 0o022, 0o644},
		{0o644, 0o077, 0o600},
		{0o755, 0o022, 0o644}, // no execute bits
		{0o640, 0o002, 0o640},
	} {
		in := unsignedV4(t).Copy(t)
		dir := filepath.Dir(in)
		os.Chmod(in, tc.in)
		unix.Umask(int(tc.umask))
		ok(t, dir, "-o", "out.rpm", "--summary", "m", in)
		unix.Umask(0o022)
		st, err := os.Stat(filepath.Join(dir, "out.rpm"))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != tc.want {
			t.Errorf("input %v, umask %v: output mode %v, want %v", tc.in, tc.umask, st.Mode().Perm(), tc.want)
		}
	}
}

// Without -f nothing at the output path is replaced, not even a dangling
// symlink.
func TestCLIOutputDanglingSymlink(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	if err := os.Symlink("missing-target", filepath.Join(dir, "out.rpm")); err != nil {
		t.Fatal(err)
	}
	fails(t, dir, "exists; use -f", "-o", "out.rpm", "--summary", "x", in)
	if _, err := os.Lstat(filepath.Join(dir, "missing-target")); err == nil {
		t.Error("wrote through the dangling symlink")
	}
	ok(t, dir, "-f", "-o", "out.rpm", "--summary", "x", in)
}

func TestCLISourceRPMRules(t *testing.T) {
	for _, fx := range fixtures(t) {
		if fx.Signed() {
			continue
		}
		in := fx.Copy(t)
		dir := filepath.Dir(in)
		fails(t, dir, "source package", "-o", "x.rpm", "--unset", "sourcerpm", in)
		fails(t, dir, "must not be empty", "-o", "x.rpm", "--sourcerpm", "", in)
		if fx.Format == 6 {
			fails(t, dir, "NAME-VERSION-RELEASE", "-o", "x.rpm", "--sourcerpm", "junk", in)
		}
	}
}

func TestCLIValidation(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"illegal character", []string{"--name", "foo>=1(bar);x"}},
		{"must start with", []string{"--name", "-rf"}},
		{"illegal character", []string{"--name", "pkgé"}},
		{"illegal character", []string{"--version", "1.0(beta)<2,é"}},
		{"illegal character", []string{"--release", "x*?"}},
		{"control character", []string{"--summary", "a\x1bb"}},
		{"control character", []string{"--vendor", "a\x01b"}},
		{"--add-requires", []string{"--add-requires", "foo >= 1\n2"}},
		{"--add-requires", []string{"--add-requires", "foo\x1b"}},
		{"--add-requires", []string{"--add-requires", "foo >= 1:2:3"}},
		{"--add-requires", []string{"--add-requires", "(foo or bar and baz)"}},
		{"not allowed", []string{"--add-provides", "(foo or bar)"}},
	} {
		fails(t, dir, tc.want, append(append([]string{"-o", "out.rpm"}, tc.args...), in)...)
	}
}

func TestCLIDependencySyntax(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	ok(t, dir, "-o", "out.rpm",
		"--add-requires", "font(:lang=en)", "--add-requires", "(foo >= 2 if bar)",
		"--add-requires", "coreutils>=8", "--add-requires", "caret >= 1^git",
		"--add-requires", "/bin/sh", // already there (with other flag bits): not duplicated
		in)
	out := filepath.Join(dir, "out.rpm")
	req := rpmtest.Deps(t, out, "requires")
	for _, want := range []string{
		"font(:lang=en)", "(foo >= 2 if bar)", "coreutils >= 8", "caret >= 1^git",
		"rpmlib(RichDependencies) <= 4.12.0-1", "rpmlib(CaretInVersions) <= 4.15.0-1",
	} {
		if !slices.Contains(req, want) {
			t.Errorf("requires lacks %q: %q", want, req)
		}
	}
	if n := len(slices.DeleteFunc(slices.Clone(req), func(s string) bool { return s != "/bin/sh" })); n != 3 {
		t.Errorf("%d /bin/sh requires, want the fixture's 3", n)
	}
	if got := rpmtest.Query(t, out, "[%{REQUIRENAME}|%{REQUIREFLAGS:deptype}\n]"); !strings.Contains(got, "rpmlib(RichDependencies)|rpmlib") {
		t.Errorf("rpmlib flags:\n%s", got)
	}
	rpmtest.InstallTest(t, out)
}

// Renaming a package only renames its real self-provides.
func TestCLIRenameKeepsOtherProvides(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	ok(t, dir, "-o", "a.rpm", "--add-provides", "remeta-fixture(module::Foo) = 3", in)
	ok(t, dir, "-o", "b.rpm", "--name", "newname", "a.rpm")
	prov := rpmtest.Deps(t, filepath.Join(dir, "b.rpm"), "provides")
	for _, want := range []string{"remeta-fixture(module::Foo) = 3", "newname = 2:1.4.2-3.fx", "newname(x86-64) = 2:1.4.2-3.fx"} {
		if !slices.Contains(prov, want) {
			t.Errorf("provides lacks %q: %q", want, prov)
		}
	}
	// '*' does not treat it as automatic either.
	ok(t, dir, "-o", "c.rpm", "--remove-provides", "*", "a.rpm")
	if prov := rpmtest.Deps(t, filepath.Join(dir, "c.rpm"), "provides"); slices.Contains(prov, "remeta-fixture(module::Foo) = 3") {
		t.Errorf("'*' kept a spec-file provide: %q", prov)
	}
}

func TestCLIEpochMax(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	ok(t, filepath.Dir(in), "-o", "out.rpm", "--epoch", "2147483647", in)
	if got := rpmtest.Query(t, filepath.Join(filepath.Dir(in), "out.rpm"), "%{EPOCH}"); got != "2147483647" {
		t.Errorf("epoch = %q", got)
	}
}
