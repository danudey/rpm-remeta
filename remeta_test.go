package remeta

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

var testPayload = bytes.Repeat([]byte("not really a cpio archive\n"), 100)

// buildRPM assembles a minimal RPM file around a fake payload.
func buildRPM(t *testing.T, v6 bool, sign func(hdr []byte) map[Tag][]byte) []byte {
	t.Helper()
	h := newHeader(tagHeaderImmutable)
	must(t, h.SetStrings(TagHeaderI18NTable, TypeStringArray, "C"))
	must(t, h.SetStrings(TagName, TypeString, "foo"))
	must(t, h.SetStrings(TagVersion, TypeString, "1.0"))
	must(t, h.SetStrings(TagRelease, TypeString, "1"))
	must(t, h.SetStrings(TagSummary, TypeI18NString, "A foo"))
	must(t, h.SetStrings(TagDescription, TypeI18NString, "Foo does things."))
	must(t, h.SetStrings(TagLicense, TypeString, "MIT"))
	must(t, h.SetStrings(TagArch, TypeString, "x86_64"))
	must(t, h.SetStrings(TagSourceRPM, TypeString, "foo-1.0-1.src.rpm"))
	h.SetInt32s(TagBuildTime, 1700000000)
	psum := sha256.Sum256(testPayload)
	must(t, h.SetStrings(5092, TypeStringArray, hex.EncodeToString(psum[:]))) // PAYLOADDIGEST
	h.SetInt32s(5093, 8)                                                      // PAYLOADDIGESTALGO = SHA256
	p := &Package{Header: h}
	must(t, p.SetDependencies(Provides, []Dependency{
		{Name: "foo", Flags: SenseEqual, Version: "1.0-1"},
		{Name: "foo(x86-64)", Flags: SenseEqual, Version: "1.0-1"},
		{Name: "config(foo)", Flags: SenseEqual, Version: "1.0-1"},
		{Name: "libfoo.so.1()(64bit)"},
	}))
	must(t, p.SetDependencies(Requires, []Dependency{
		{Name: "/bin/sh", Flags: 1 << 9},
		{Name: "config(foo)", Flags: SenseEqual, Version: "1.0-1"},
		{Name: "glibc", Flags: SenseGreater | SenseEqual, Version: "2.34"},
	}))
	if v6 {
		h.SetInt32s(TagRPMFormat, 6)
	}
	hdr := h.Bytes()

	sig := newHeader(tagHeaderSignatures)
	sum := sha256.Sum256(hdr)
	must(t, sig.SetStrings(SigTagSHA256, TypeString, hex.EncodeToString(sum[:])))
	if !v6 {
		sig.SetInt32s(SigTagSize, uint32(len(hdr)+len(testPayload)))
		sig.SetInt32s(SigTagPayloadSize, uint32(len(testPayload)))
		m := md5.Sum(append(slices.Clone(hdr), testPayload...))
		sig.SetBin(SigTagMD5, m[:])
	}
	if sign != nil {
		for tag, v := range sign(hdr) {
			sig.SetBin(tag, v)
		}
	}
	sb := sig.Bytes()

	lead := make([]byte, leadSize)
	copy(lead, leadMagic)
	lead[4] = 3
	copy(lead[10:], "foo-1.0-1")
	lead[79] = 5

	var out bytes.Buffer
	out.Write(lead)
	out.Write(sb)
	out.Write(make([]byte, padding(int64(len(sb)))))
	out.Write(hdr)
	out.Write(testPayload)
	return out.Bytes()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rewrite(t *testing.T, in []byte, edit func(*Package), opts WriteOptions) ([]byte, *WriteResult) {
	t.Helper()
	p, err := Read(bytes.NewReader(in))
	must(t, err)
	if edit != nil {
		edit(p)
	}
	var out bytes.Buffer
	res, err := p.Write(t.Context(), &out, opts)
	must(t, err)
	return out.Bytes(), res
}

func TestNoChangeIsByteIdentical(t *testing.T) {
	in := buildRPM(t, false, nil)
	out, res := rewrite(t, in, nil, WriteOptions{})
	if !bytes.Equal(in, out) || res.Modified {
		t.Fatal("unmodified package was not reproduced exactly")
	}
}

func TestEditAndDigests(t *testing.T) {
	in := buildRPM(t, false, nil)
	out, res := rewrite(t, in, func(p *Package) {
		must(t, p.Set(FieldName, "bar"))
		must(t, p.Set(FieldVersion, "2.0"))
		must(t, p.Set(FieldSummary, "A bar"))
		must(t, p.Set(FieldVendor, "Acme"))
		p.SetEpoch(1)
		if _, err := p.SyncSelfProvides(); err != nil {
			t.Fatal(err)
		}
		must(t, p.AddDependency(Requires, Dependency{Name: "bash", Flags: SenseGreater | SenseEqual, Version: "5"}))
		if n, _ := p.RemoveDependency(Requires, "glibc"); n != 1 {
			t.Fatalf("removed %d glibc requires", n)
		}
	}, WriteOptions{})
	if !res.Modified || res.Signed || res.SignatureRemoved {
		t.Fatalf("unexpected result %+v", res)
	}

	p, err := Read(bytes.NewReader(out))
	must(t, err)
	if got := p.NEVRA(); got != "bar-1:2.0-1.x86_64" {
		t.Errorf("NEVRA = %q", got)
	}
	if p.Get(FieldSummary) != "A bar" || p.Get(FieldVendor) != "Acme" || p.Get(FieldLicense) != "MIT" {
		t.Error("text fields not as expected")
	}
	wantProv := []string{"bar = 1:2.0-1", "bar(x86-64) = 1:2.0-1", "config(bar) = 1:2.0-1", "libfoo.so.1()(64bit)"}
	checkDeps(t, p.Dependencies(Provides), wantProv)
	checkDeps(t, p.Dependencies(Requires), []string{"/bin/sh", "config(bar) = 1:2.0-1", "bash >= 5"})
	if p.Dependencies(Requires)[0].Flags != 1<<9 {
		t.Error("non-comparison flag bits were lost")
	}

	// Signature header digests must match the new header.
	hdr := p.Header.Bytes()
	if !bytes.Equal(hdr, p.origHeaderRaw) {
		t.Fatal("re-serialising a parsed header is not stable")
	}
	sum := sha256.Sum256(hdr)
	if p.Signature.String(SigTagSHA256) != hex.EncodeToString(sum[:]) {
		t.Error("SHA256 digest not updated")
	}
	if got := p.Signature.Get(SigTagSize).Ints()[0]; got != int64(len(hdr)+len(testPayload)) {
		t.Errorf("SIZE = %d", got)
	}
	if !bytes.HasSuffix(out, testPayload) {
		t.Error("payload not preserved")
	}
	if !bytes.HasPrefix(out[10:], []byte("bar-1:2.0-1\x00")) {
		t.Error("lead name not updated")
	}
}

func checkDeps(t *testing.T, deps []Dependency, want []string) {
	t.Helper()
	if len(deps) != len(want) {
		t.Fatalf("got %v, want %v", deps, want)
	}
	for i := range deps {
		if deps[i].String() != want[i] {
			t.Errorf("dep %d = %q, want %q", i, deps[i], want[i])
		}
	}
}

func testEntity(t *testing.T, algo packet.PublicKeyAlgorithm) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Test", "", "test@example.com", &packet.Config{Algorithm: algo, RSABits: 2048})
	must(t, err)
	return e
}

func TestSignatureRemovedWhenModified(t *testing.T) {
	ent := testEntity(t, packet.PubKeyAlgoEdDSA)
	signer := &OpenPGPSigner{Entity: ent}
	in := buildRPM(t, false, func(hdr []byte) map[Tag][]byte {
		s, err := signer.Sign(t.Context(), hdr)
		must(t, err)
		return map[Tag][]byte{SigTagDSA: s}
	})

	p, err := Read(bytes.NewReader(in))
	must(t, err)
	if !p.Signed() {
		t.Fatal("input should be signed")
	}

	out, res := rewrite(t, in, func(p *Package) { must(t, p.Set(FieldRelease, "2")) }, WriteOptions{})
	if !res.SignatureRemoved {
		t.Error("SignatureRemoved not reported")
	}
	p, err = Read(bytes.NewReader(out))
	must(t, err)
	if p.Signed() {
		t.Error("stale signature left in place")
	}
}

func TestResign(t *testing.T) {
	for _, tc := range []struct {
		name string
		algo packet.PublicKeyAlgorithm
		v6   bool
		tag  Tag
	}{
		{"v4-rsa", packet.PubKeyAlgoRSA, false, SigTagRSA},
		{"v4-eddsa", packet.PubKeyAlgoEdDSA, false, SigTagDSA},
		{"v6-eddsa", packet.PubKeyAlgoEdDSA, true, SigTagOpenPGP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ent := testEntity(t, tc.algo)
			in := buildRPM(t, tc.v6, nil)
			out, res := rewrite(t, in, func(p *Package) { must(t, p.Set(FieldName, "baz")) },
				WriteOptions{Signer: &OpenPGPSigner{Entity: ent}})
			if !res.Signed || res.SignatureRemoved {
				t.Fatalf("unexpected result %+v", res)
			}
			p, err := Read(bytes.NewReader(out))
			must(t, err)
			for _, other := range signatureTags {
				if other != tc.tag && p.Signature.Has(other) {
					t.Errorf("unexpected signature tag %d", other)
				}
			}
			e := p.Signature.Get(tc.tag)
			if e == nil {
				t.Fatalf("signature tag %d missing", tc.tag)
			}
			sig := e.Data
			if tc.tag == SigTagOpenPGP {
				sig, err = base64.StdEncoding.DecodeString(e.Strings()[0])
				must(t, err)
			}
			_, err = openpgp.CheckDetachedSignature(openpgp.EntityList{ent},
				bytes.NewReader(p.origHeaderRaw), bytes.NewReader(sig), nil)
			if err != nil {
				t.Fatalf("signature does not verify: %v", err)
			}
		})
	}
}

func TestParseDependency(t *testing.T) {
	for in, want := range map[string]string{
		"foo":                "foo",
		"foo >= 1.0":         "foo >= 1.0",
		"foo>=1.0":           "foo >= 1.0",
		"foo == 1:2-3":       "foo = 1:2-3",
		" foo < 2 ":          "foo < 2",
		"libc.so.6()(64bit)": "libc.so.6()(64bit)",
	} {
		d, err := ParseDependency(in)
		if err != nil || d.String() != want {
			t.Errorf("ParseDependency(%q) = %q, %v; want %q", in, d, err, want)
		}
	}
	for _, bad := range []string{"", "foo >=", "foo bar", ">= 1", "foo => <= 1", "foo !~ 1"} {
		if _, err := ParseDependency(bad); err == nil {
			t.Errorf("ParseDependency(%q) succeeded", bad)
		}
	}
}

func TestValidation(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	for _, c := range []struct {
		f Field
		v string
	}{{FieldName, ""}, {FieldName, "a b"}, {FieldVersion, "1-2"}, {FieldRelease, "1:2"}} {
		if err := p.Set(c.f, c.v); err == nil {
			t.Errorf("Set(%s, %q) succeeded", c.f.Name, c.v)
		}
	}
	if err := p.Unset(FieldName); err == nil {
		t.Error("removing name succeeded")
	}
}

// TestRPMVerifies checks rewritten packages with the real rpm tooling when
// it is installed.
func TestRPMVerifies(t *testing.T) {
	if _, err := exec.LookPath("rpmkeys"); err != nil {
		t.Skip("rpmkeys not installed")
	}
	for _, v6 := range []bool{false, true} {
		out, _ := rewrite(t, buildRPM(t, v6, nil), func(p *Package) {
			must(t, p.Set(FieldName, "renamed"))
			must(t, p.Set(FieldDescription, "New\ndescription"))
		}, WriteOptions{})
		path := filepath.Join(t.TempDir(), "x.rpm")
		must(t, os.WriteFile(path, out, 0o644))
		cmd := exec.Command("rpmkeys", "-Kv", "--nosignature", path)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("v6=%v: rpmkeys --checksig failed: %v\n%s", v6, err, b)
		}
		b, err := exec.Command("rpm", "-qp", "--nosignature", "--qf", "%{NAME} %{DESCRIPTION}", path).CombinedOutput()
		if err != nil || string(b) != "renamed New\ndescription" {
			t.Errorf("v6=%v: rpm -qp: %q %v", v6, b, err)
		}
	}
}

func TestClearDependenciesKeepsAutomatic(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	must(t, p.SetDependencies(Requires, []Dependency{
		{Name: "rpmlib(PayloadIsZstd)", Flags: SenseRPMLib | SenseLess | SenseEqual, Version: "5.4.18-1"},
		{Name: "/bin/sh", Flags: SenseInterp | 1<<9},
		{Name: "libc.so.6()(64bit)", Flags: SenseFindRequires},
		{Name: "config(foo)", Flags: SenseConfig | SenseEqual, Version: "1.0-1"},
		{Name: "explicitdep", Flags: SenseGreater | SenseEqual, Version: "2"},
		{Name: "explicitpost", Flags: 1 << 10}, // Requires(post): written in the spec
	}))
	removed, kept, err := p.ClearDependencies(Requires)
	must(t, err)
	if removed != 2 || kept != 4 {
		t.Errorf("removed %d kept %d, want 2 and 4", removed, kept)
	}
	for _, d := range p.Dependencies(Requires) {
		if d.Name == "explicitdep" || d.Name == "explicitpost" {
			t.Errorf("%s not removed", d.Name)
		}
	}

	// Self-provides are kept; others go.
	_, _, err = p.ClearDependencies(Provides)
	must(t, err)
	checkDeps(t, p.Dependencies(Provides), []string{"foo = 1.0-1", "foo(x86-64) = 1.0-1", "config(foo) = 1.0-1"})

	// Explicit removal by name still works for automatic entries.
	if n, _ := p.RemoveDependency(Requires, "rpmlib(PayloadIsZstd)"); n != 1 {
		t.Error("explicit removal of rpmlib dep failed")
	}
}
