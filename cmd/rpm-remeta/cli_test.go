package main

// Functional tests: build the real binary and run it as a subprocess against
// the fixtures, checking results with the real rpm tools.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

var binary, coverDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "rpm-remeta-bin-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "rpm-remeta")
	build := []string{"build", "-o", binary}
	// With RPM_REMETA_COVERDIR set, build an instrumented binary whose runs
	// write coverage data there (go tool covdata percent -i DIR). go test
	// overrides GOCOVERDIR for itself, hence the separate variable.
	if coverDir = os.Getenv("RPM_REMETA_COVERDIR"); coverDir != "" {
		build = append(build, "-cover", "-coverpkg=github.com/danudey/rpm-remeta/...")
	}
	if out, err := exec.Command("go", append(build, ".")...).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building rpm-remeta: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type result struct {
	stdout, stderr string
	code           int
}

// runCLI runs the binary in dir with args. env entries are added to the
// environment.
func runCLI(t *testing.T, dir string, env []string, args ...string) result {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if coverDir != "" {
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+coverDir)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := result{stdout: stdout.String(), stderr: stderr.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return r
}

// ok runs the binary and fails the test unless it exits 0.
func ok(t *testing.T, dir string, args ...string) result {
	t.Helper()
	r := runCLI(t, dir, nil, args...)
	if r.code != 0 {
		t.Fatalf("rpm-remeta %q: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

// fails runs the binary and checks that it exits 1 with an error mentioning
// want, and leaves the directory as it was.
func fails(t *testing.T, dir, want string, args ...string) {
	t.Helper()
	before := listDir(t, dir)
	r := runCLI(t, dir, nil, args...)
	if r.code != 1 {
		t.Errorf("rpm-remeta %q: exit %d, want 1\nstderr: %s", args, r.code, r.stderr)
	}
	if !strings.HasPrefix(r.stderr, "rpm-remeta: error: ") || !strings.Contains(r.stderr, want) {
		t.Errorf("rpm-remeta %q: stderr %q, want error containing %q", args, r.stderr, want)
	}
	if after := listDir(t, dir); !slices.Equal(before, after) {
		t.Errorf("rpm-remeta %q: failed run changed the directory: %q -> %q", args, before, after)
	}
}

// listDir lists names and sizes, so both new files and rewrites show up.
func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		info, _ := e.Info()
		out = append(out, fmt.Sprintf("%s:%d", e.Name(), info.Size()))
	}
	return out
}

func fixtures(t *testing.T) []rpmtest.Fixture { return rpmtest.Fixtures(t) }

func unsignedV4(t *testing.T) rpmtest.Fixture { return fixtures(t)[0] }

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCLIHelp(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		r := ok(t, t.TempDir(), arg)
		if !strings.Contains(r.stdout, "USAGE") || !strings.Contains(r.stdout, "--remove-conflicts") || r.stderr != "" {
			t.Errorf("%s: stdout %.100q stderr %q", arg, r.stdout, r.stderr)
		}
	}
}

func TestCLIShow(t *testing.T) {
	for _, fx := range fixtures(t) {
		in := fx.Copy(t)
		dir := filepath.Dir(in)
		r := ok(t, dir, "--show", in)
		for _, want := range []string{"remeta-fixture", "1.4.2", "explicitdep >= 2.0", "Example Vendor"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("%s: --show lacks %q:\n%s", fx.Name, want, r.stdout)
			}
		}
		r = ok(t, dir, "--show-tags", in)
		if !strings.Contains(r.stdout, "signature:") || !strings.Contains(r.stdout, "header:") {
			t.Errorf("%s: --show-tags:\n%.300s", fx.Name, r.stdout)
		}
		if n := len(listDir(t, dir)); n != 1 {
			t.Errorf("%s: --show wrote files", fx.Name)
		}
	}
}

func TestCLIDefaultOutputAndSignatureWarning(t *testing.T) {
	kr := rpmtest.TestKeyring(t)
	for _, fx := range fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			in := fx.Copy(t)
			dir := filepath.Dir(in)
			orig := mustRead(t, in)
			r := ok(t, dir, "--release", "9", in)

			out := filepath.Join(dir, "remeta-fixture-1.4.2-9.x86_64.rpm")
			if r.stdout != fmt.Sprintf("wrote %s: remeta-fixture-2:1.4.2-9.x86_64\n", out) {
				t.Errorf("stdout = %q", r.stdout)
			}
			if warned := strings.Contains(r.stderr, "REMOVED"); warned != fx.Signed() {
				t.Errorf("signature warning = %v, signed = %v; stderr %q", warned, fx.Signed(), r.stderr)
			}
			if !fx.Signed() && r.stderr != "" {
				t.Errorf("unexpected stderr %q", r.stderr)
			}
			if !bytes.Equal(orig, mustRead(t, in)) {
				t.Error("input modified")
			}
			kr.MustVerify(t, out, 0)
			if got := rpmtest.Query(t, out, "%{NEVRA}"); got != "remeta-fixture-2:1.4.2-9.x86_64" {
				t.Errorf("NEVRA = %q", got)
			}
			rpmtest.InstallTest(t, out)
		})
	}
}

func TestCLINoChanges(t *testing.T) {
	for _, fx := range fixtures(t) {
		in := fx.Copy(t)
		r := ok(t, filepath.Dir(in), "-o", "copy.rpm", in)
		if !strings.Contains(r.stderr, "no changes") {
			t.Errorf("%s: no warning: %q", fx.Name, r.stderr)
		}
		if !bytes.Equal(mustRead(t, in), mustRead(t, filepath.Join(filepath.Dir(in), "copy.rpm"))) {
			t.Errorf("%s: copy not byte-identical", fx.Name)
		}
	}
}

func TestCLIOutputRules(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	base := filepath.Base(in)

	// Default name already exists: refuse, unless -f.
	existing := filepath.Join(dir, "remeta-fixture-1.4.2-5.x86_64.rpm")
	if err := os.WriteFile(existing, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	fails(t, dir, "exists; use -f", "--release", "5", base)
	ok(t, dir, "-f", "--release", "5", base)
	if got := rpmtest.Query(t, existing, "%{RELEASE}"); got != "5" {
		t.Errorf("-f output release = %q", got)
	}

	// Writing over the input needs --in-place.
	fails(t, dir, "would overwrite the input", "-o", base, "--release", "6", base)
	fails(t, dir, "would overwrite the input", "-f", "-o", "./"+base, "--release", "6", base)
	fails(t, dir, "mutually exclusive", "-o", "x.rpm", "--in-place", "--release", "6", base)

	// -o into a subdirectory, flags after the positional argument.
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	ok(t, dir, base, "--release", "7", "-o", "sub/out.rpm")
	if got := rpmtest.Query(t, filepath.Join(dir, "sub", "out.rpm"), "%{RELEASE}"); got != "7" {
		t.Errorf("sub/out.rpm release = %q", got)
	}
	// -o into a missing directory.
	fails(t, dir, "no such file", "-o", "missing/out.rpm", "--release", "8", base)
}

func TestCLIInPlace(t *testing.T) {
	kr := rpmtest.TestKeyring(t)
	for _, fx := range fixtures(t) {
		in := fx.Copy(t)
		dir := filepath.Dir(in)
		if err := os.Chmod(in, 0o640); err != nil {
			t.Fatal(err)
		}
		ok(t, dir, "--in-place", "--summary", "in place", in)
		if got := rpmtest.Query(t, in, "%{SUMMARY}"); got != "in place" {
			t.Errorf("%s: summary = %q", fx.Name, got)
		}
		if st, _ := os.Stat(in); st.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode = %v", fx.Name, st.Mode().Perm())
		}
		if got := listDir(t, dir); len(got) != 1 {
			t.Errorf("%s: leftovers: %q", fx.Name, got)
		}
		kr.MustVerify(t, in, 0)
	}
}

func TestCLIEveryField(t *testing.T) {
	desc := "Multi-line\ndescription with: colons, commas and \"quotes\"\n\nand a blank line"
	for _, fx := range fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			in := fx.Copy(t)
			dir := filepath.Dir(in)
			if err := os.WriteFile(filepath.Join(dir, "desc.txt"), []byte(desc+"\n\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ok(t, dir, "-o", "out.rpm",
				"--name", "nm", "--version", "2.0~beta", "--release", "4", "--epoch", "11",
				"--summary", "Sum, mary", "--description-file", "desc.txt",
				"--group", "Grp", "--license", "GPL-2.0-or-later", "--vendor", "Vnd",
				"--packager", "Pkgr <p@example.invalid>", "--url", "https://u.invalid",
				"--bugurl", "https://b.invalid", "--distribution", "Dst",
				"--disturl", "https://du.invalid", "--disttag", "dt:9", "--buildhost", "bh.invalid",
				"--sourcerpm", "nm-2.0~beta-4.src.rpm", "--buildtime", "2030-01-02T03:04:05Z",
				in)
			out := filepath.Join(dir, "out.rpm")
			got := rpmtest.Query(t, out, strings.Join([]string{
				"%{NAME}", "%{VERSION}", "%{RELEASE}", "%{EPOCH}", "%{SUMMARY}", "%{DESCRIPTION}",
				"%{GROUP}", "%{LICENSE}", "%{VENDOR}", "%{PACKAGER}", "%{URL}", "%{BUGURL}",
				"%{DISTRIBUTION}", "%{DISTURL}", "%{DISTTAG}", "%{BUILDHOST}", "%{SOURCERPM}", "%{BUILDTIME}",
			}, "|"))
			want := strings.Join([]string{
				"nm", "2.0~beta", "4", "11", "Sum, mary", desc,
				"Grp", "GPL-2.0-or-later", "Vnd", "Pkgr <p@example.invalid>", "https://u.invalid", "https://b.invalid",
				"Dst", "https://du.invalid", "dt:9", "bh.invalid", "nm-2.0~beta-4.src.rpm", "1893553445",
			}, "|")
			if got != want {
				t.Errorf("rpm -qp:\n got %q\nwant %q", got, want)
			}
			if fx.Format == 6 {
				if got := rpmtest.Query(t, out, "%{SOURCENEVR}"); got != "nm-11:2.0~beta-4" {
					t.Errorf("SOURCENEVR = %q", got)
				}
			}
			// The '~' in the new version needs rpmlib(TildeInVersions), as
			// rpmbuild would have recorded.
			if req := rpmtest.Deps(t, out, "requires"); !slices.Contains(req, "rpmlib(TildeInVersions) <= 4.10.0-1") {
				t.Errorf("requires lacks rpmlib(TildeInVersions): %q", req)
			}
			// Self-provides follow the new identity.
			prov := rpmtest.Deps(t, out, "provides")
			for _, p := range []string{"nm = 11:2.0~beta-4", "nm(x86-64) = 11:2.0~beta-4", "config(nm) = 11:2.0~beta-4"} {
				if !slices.Contains(prov, p) {
					t.Errorf("provides lacks %q: %q", p, prov)
				}
			}
			rpmtest.TestKeyring(t).MustVerify(t, out, 0)
			rpmtest.InstallTest(t, out)
		})
	}
}

func TestCLIUnsetAndEpoch(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	ok(t, dir, "-o", "a.rpm", "--unset", "vendor", "--unset", "url", "--unset", "packager", "--epoch", "none", in)
	got := rpmtest.Query(t, filepath.Join(dir, "a.rpm"), "%{VENDOR}|%{URL}|%{PACKAGER}|%{EPOCH}|%{BUGURL}")
	if got != "(none)|(none)|(none)|(none)|https://example.invalid/remeta/issues" {
		t.Errorf("got %q", got)
	}
	// Epoch removal shows in the self-provides too.
	if prov := rpmtest.Deps(t, filepath.Join(dir, "a.rpm"), "provides"); !slices.Contains(prov, "remeta-fixture = 1.4.2-3.fx") {
		t.Errorf("provides = %q", prov)
	}
	ok(t, dir, "-o", "b.rpm", "--epoch", "0", in)
	if got := rpmtest.Query(t, filepath.Join(dir, "b.rpm"), "%{EPOCH}"); got != "0" {
		t.Errorf("epoch 0 = %q", got)
	}

	fails(t, dir, "required", "-o", "c.rpm", "--unset", "name", in)
	fails(t, dir, `unknown field "bogus"`, "-o", "c.rpm", "--unset", "bogus", in)
	fails(t, dir, "--epoch", "-o", "c.rpm", "--epoch", "abc", in)
	fails(t, dir, "--epoch", "-o", "c.rpm", "--epoch", "-1", in)
	fails(t, dir, "--epoch", "-o", "c.rpm", "--epoch", "4294967296", in)
	fails(t, dir, "at most 2147483647", "-o", "c.rpm", "--epoch", "2147483648", in)
	fails(t, dir, "at most 2147483647", "-o", "c.rpm", "--epoch", "4294967295", in)
	fails(t, dir, "--buildtime", "-o", "c.rpm", "--buildtime", "yesterday", in)
	fails(t, dir, "out of range", "-o", "c.rpm", "--buildtime", "-5", in)
	fails(t, dir, "no such file", "-o", "c.rpm", "--description-file", "missing.txt", in)
}

// TestCLIDependencies replaces every dependency kind with '*' + add, and
// checks what rpm reports afterwards.
func TestCLIDependencies(t *testing.T) {
	// What '*' keeps (rpmlib() entries are checked separately).
	kept := map[string][]string{
		"requires": {"/bin/sh", "/bin/sh", "config(remeta-fixture) = 2:1.4.2-3.fx"},
		"provides": {"config(remeta-fixture) = 2:1.4.2-3.fx", "remeta-fixture = 2:1.4.2-3.fx", "remeta-fixture(x86-64) = 2:1.4.2-3.fx"},
	}
	for _, fx := range fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			in := fx.Copy(t)
			dir := filepath.Dir(in)
			args := []string{"-o", "out.rpm"}
			for _, k := range []string{"requires", "provides", "conflicts", "obsoletes", "recommends", "suggests", "supplements", "enhances"} {
				// Additions are given before the removal on purpose: order
				// on the command line doesn't matter.
				args = append(args, "--add-"+k, "new-"+k+" >= 1.0", "--add-"+k, "a,b-"+k, "--remove-"+k, "*")
			}
			r := ok(t, dir, append(args, in)...)
			if !strings.Contains(r.stderr, "kept") {
				t.Errorf("no note about kept automatic deps: %q", r.stderr)
			}
			out := filepath.Join(dir, "out.rpm")
			for _, k := range []string{"requires", "provides", "conflicts", "obsoletes", "recommends", "suggests", "supplements", "enhances"} {
				want := append(slices.Clone(kept[k]), "a,b-"+k, "new-"+k+" >= 1.0")
				slices.Sort(want)
				got := rpmtest.Deps(t, out, k)
				var rpmlib int
				got = slices.DeleteFunc(got, func(d string) bool {
					if strings.HasPrefix(d, "rpmlib(") {
						rpmlib++
						return true
					}
					return false
				})
				if !slices.Equal(got, want) {
					t.Errorf("%s:\n got %q\nwant %q", k, got, want)
				}
				if k == "requires" && rpmlib == 0 {
					t.Error("rpmlib() requirements removed by '*'")
				}
			}
			rpmtest.TestKeyring(t).MustVerify(t, out, 0)
			rpmtest.InstallTest(t, out)
		})
	}
}

func TestCLIRemoveByName(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	r := ok(t, dir, "-o", "out.rpm",
		"--remove-requires", "perl(File::Spec)", "--remove-requires", "rpmlib(PayloadFilesHavePrefix)",
		"--remove-requires", "/bin/sh", "--remove-conflicts", "nothere", in)
	if !strings.Contains(r.stderr, `no conflicts entry named "nothere"`) {
		t.Errorf("stderr = %q", r.stderr)
	}
	got := rpmtest.Deps(t, filepath.Join(dir, "out.rpm"), "requires")
	for _, gone := range []string{"perl(File::Spec)", "rpmlib(PayloadFilesHavePrefix) <= 4.0-1", "/bin/sh"} {
		if slices.Contains(got, gone) {
			t.Errorf("%q not removed: %q", gone, got)
		}
	}
	if !slices.Contains(got, "explicitdep >= 2.0") {
		t.Errorf("unrelated requires removed: %q", got)
	}
	fails(t, dir, "--add-requires", "-o", "x.rpm", "--add-requires", "foo >=", in)
	fails(t, dir, "--add-requires", "-o", "x.rpm", "--add-requires", "two words", in)
}

func TestCLINoSyncProvides(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	ok(t, dir, "-o", "out.rpm", "--name", "other", "--no-sync-provides", in)
	prov := rpmtest.Deps(t, filepath.Join(dir, "out.rpm"), "provides")
	if !slices.Contains(prov, "remeta-fixture = 2:1.4.2-3.fx") || slices.Contains(prov, "other = 2:1.4.2-3.fx") {
		t.Errorf("provides = %q", prov)
	}
	// Explicit dependency edits apply after the sync, so they win.
	ok(t, dir, "-o", "out2.rpm", "--name", "other", "--remove-provides", "other", in)
	if prov := rpmtest.Deps(t, filepath.Join(dir, "out2.rpm"), "provides"); slices.Contains(prov, "other = 2:1.4.2-3.fx") {
		t.Errorf("--remove-provides of the synced name ignored: %q", prov)
	}
}

func TestCLISignKey(t *testing.T) {
	kr := rpmtest.TestKeyring(t)
	for _, fx := range fixtures(t) {
		for _, key := range []string{"rsa", "ed25519"} {
			t.Run(fx.Name+"/"+key, func(t *testing.T) {
				in := fx.Copy(t)
				dir := filepath.Dir(in)
				r := ok(t, dir, "-o", "out.rpm", "--release", "2", "--sign-key", rpmtest.Key(key+".sec.asc"), in)
				if !strings.Contains(r.stdout, "(signed)") || strings.Contains(r.stderr, "REMOVED") {
					t.Errorf("stdout %q stderr %q", r.stdout, r.stderr)
				}
				c := kr.MustVerify(t, filepath.Join(dir, "out.rpm"), 1)
				alg := map[string]string{"rsa": "RSA", "ed25519": "EdDSA"}[key]
				if s := c.Signatures(); len(s) != 1 || !strings.Contains(s[0], alg) {
					t.Errorf("signatures = %q", s)
				}
				// Sign only, no edit: v6 packages keep a signature by
				// another key, v4 ones lose it with a warning.
				r = ok(t, dir, "-o", "signed.rpm", "--sign-key", rpmtest.Key(key+".sec.asc"), in)
				otherKey := fx.Signed() && fx.Signer != key
				wantSigs := 1
				if otherKey && fx.Format == 6 {
					wantSigs = 2
				}
				kr.MustVerify(t, filepath.Join(dir, "signed.rpm"), wantSigs)
				if warned := strings.Contains(r.stderr, "replaced"); warned != (otherKey && fx.Format == 4) {
					t.Errorf("replaced warning = %v; stderr %q", warned, r.stderr)
				}
				// rpm < 4.16 can't verify EdDSA: say so for v4 packages.
				if warned := strings.Contains(r.stderr, "rpm < 4.16"); warned != (key == "ed25519" && fx.Format == 4) {
					t.Errorf("EdDSA warning = %v; stderr %q", warned, r.stderr)
				}
			})
		}
	}
}

func TestCLISignKeyPassphrase(t *testing.T) {
	dir := t.TempDir()
	// A passphrase-protected copy of the RSA test key.
	el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(mustRead(t, rpmtest.Key("rsa.sec.asc"))))
	if err != nil {
		t.Fatal(err)
	}
	if err := el[0].EncryptPrivateKeys([]byte("pass phrase"), &packet.Config{}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, _ := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err := el[0].SerializePrivateWithoutSigning(w, nil); err != nil {
		t.Fatal(err)
	}
	w.Close()
	key := filepath.Join(dir, "enc.asc")
	os.WriteFile(key, buf.Bytes(), 0o600)
	os.WriteFile(filepath.Join(dir, "pass.txt"), []byte("pass phrase\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "wrong.txt"), []byte("nope\n"), 0o600)
	in := filepath.Join(dir, "in.rpm")
	os.WriteFile(in, mustRead(t, unsignedV4(t).Path), 0o644)
	kr := rpmtest.TestKeyring(t)

	fails(t, dir, "passphrase", "-o", "o.rpm", "--sign-key", key, in)
	fails(t, dir, "unlocking", "-o", "o.rpm", "--sign-key", key, "--sign-passphrase-file", "wrong.txt", in)
	fails(t, dir, "no such file", "-o", "o.rpm", "--sign-key", "missing.asc", in)
	fails(t, dir, "parsing OpenPGP key", "-o", "o.rpm", "--sign-key", "pass.txt", in)

	ok(t, dir, "-o", "a.rpm", "--sign-key", key, "--sign-passphrase-file", "pass.txt", in)
	kr.MustVerify(t, filepath.Join(dir, "a.rpm"), 1)

	r := runCLI(t, dir, []string{"RPM_REMETA_PASSPHRASE=pass phrase"}, "-o", "b.rpm", "--sign-key", key, in)
	if r.code != 0 {
		t.Fatalf("env passphrase: %s", r.stderr)
	}
	kr.MustVerify(t, filepath.Join(dir, "b.rpm"), 1)
}

func TestCLIGPGName(t *testing.T) {
	rpmtest.Need(t, "gpg", "gpgconf")
	home, err := os.MkdirTemp("", "remeta-gpg-") // short path for the agent socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	rpmtest.Run(t, "gpg", "--homedir", home, "--batch", "--import", rpmtest.Key("rsa.sec.asc"), rpmtest.Key("ed25519.sec.asc"))
	kr := rpmtest.TestKeyring(t)
	for _, fx := range fixtures(t) {
		in := fx.Copy(t)
		dir := filepath.Dir(in)
		ok(t, dir, "-o", "out.rpm", "--release", "3", "--gpg-name", "ed25519@example.invalid", "--gpg-homedir", home, in)
		kr.MustVerify(t, filepath.Join(dir, "out.rpm"), 1)
		// GNUPGHOME works as well as --gpg-homedir.
		r := runCLI(t, dir, []string{"GNUPGHOME=" + home}, "-o", "out2.rpm", "--gpg-name", "rsa@example.invalid", in)
		if r.code != 0 {
			t.Fatalf("%s: GNUPGHOME: %s", fx.Name, r.stderr)
		}
		// Sign only: an rpm v6 package keeps its existing ed25519 signature.
		want := 1
		if fx.Format == 6 && fx.Signer == "ed25519" {
			want = 2
		}
		kr.MustVerify(t, filepath.Join(dir, "out2.rpm"), want)
		fails(t, dir, "gpg", "-o", "out3.rpm", "--release", "4", "--gpg-name", "nobody@example.invalid", "--gpg-homedir", home, in)
	}
}

func TestCLIErrors(t *testing.T) {
	in := unsignedV4(t).Copy(t)
	dir := filepath.Dir(in)
	os.WriteFile(filepath.Join(dir, "junk.rpm"), []byte("this is not an rpm"), 0o644)
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"exactly one input", nil},
		{"exactly one input", []string{in, in}},
		{"no such file", []string{"--release", "2", "missing.rpm"}},
		{"not an RPM", []string{"--release", "2", "junk.rpm"}},
		{"flag provided but not defined", []string{"--bogus", in}},
		{"run with -h", []string{"--bogus", in}},
		{"whitespace", []string{"--name", "a b", in}},
		{"needs --sign-key", []string{"--release", "2", "--sign-passphrase-file", "x", in}},
		{"needs --gpg-name", []string{"--release", "2", "--gpg-homedir", "/tmp", in}},
		{"needs --gpg-name", []string{"--release", "2", "--sign-key", rpmtest.Key("rsa.sec.asc"), "--gpg-homedir", "/tmp", in}},
		{"must not contain '-'", []string{"--version", "1-2", in}},
		{"must not be empty", []string{"--release", "", in}},
		{"mutually exclusive", []string{"--sign-key", rpmtest.Key("rsa.sec.asc"), "--gpg-name", "x", in}},
		{"flag needs an argument", []string{in, "--release"}},
	} {
		fails(t, dir, tc.want, tc.args...)
	}
}
