package remeta

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

func TestParseDependencyParentheses(t *testing.T) {
	for _, tc := range []struct {
		in    string
		name  string
		flags DepFlags
		ver   string
	}{
		// An operator inside parentheses is part of the name.
		{"font(:lang=en)", "font(:lang=en)", 0, ""},
		{"font(:lang=en) >= 1", "font(:lang=en)", SenseGreater | SenseEqual, "1"},
		{"bar(x>y)", "bar(x>y)", 0, ""},
		{"coreutils>=8", "coreutils", SenseGreater | SenseEqual, "8"},
		// Rich dependencies are stored whole, without flags.
		{"(foo if bar)", "(foo if bar)", 0, ""},
		{"  (foo >= 2 with foo < 3)  ", "(foo >= 2 with foo < 3)", 0, ""},
		{"(a or (b and c(x)))", "(a or (b and c(x)))", 0, ""},
		{"(a if b else c)", "(a if b else c)", 0, ""},
		{"(a)", "(a)", 0, ""},
	} {
		d, err := ParseDependency(tc.in)
		if err != nil {
			t.Errorf("ParseDependency(%q): %v", tc.in, err)
			continue
		}
		if d.Name != tc.name || d.Flags != tc.flags || d.Version != tc.ver {
			t.Errorf("ParseDependency(%q) = %+v", tc.in, d)
		}
	}
	for _, bad := range []string{
		"foo(bar", "foo)bar", "foo(a=b", "-foo", ".foo", "foo\x1b", "foo >= 1\n2",
		"foo >= 1:2:3", "foo >= 1-2-3", "foo >= a:2", "foo >= 1..2", "foo >= 1(x)", "foo >= 1é",
		"(foo", "(foo or)", "(or foo)", "(foo frob bar)", "(a or b and c)", "(a if b if c)",
		"(a else b)", "(a) b", "(a >= )", "(-a)",
	} {
		if d, err := ParseDependency(bad); err == nil {
			t.Errorf("ParseDependency(%q) = %+v, want error", bad, d)
		}
	}
}

func TestAddDependencyRules(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	before := len(p.Dependencies(Requires))
	// Same name, comparison and version as an existing entry with other
	// flag bits (the fixture's /bin/sh entries): not added again.
	must(t, p.AddDependency(Requires, Dependency{Name: "/bin/sh"}))
	must(t, p.AddDependency(Requires, Dependency{Name: "config(remeta-fixture)", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}))
	if n := len(p.Dependencies(Requires)); n != before {
		t.Errorf("duplicates added: %d -> %d", before, n)
	}
	for _, tc := range []struct {
		kind DepKind
		d    Dependency
	}{
		{Provides, Dependency{Name: "(a or b)"}},
		{Obsoletes, Dependency{Name: "(a or b)"}},
		{Requires, Dependency{Name: "(a or b)", Flags: SenseEqual, Version: "1"}},
		{Requires, Dependency{Name: "a b"}},
		{Requires, Dependency{Name: "a\nb"}},
		{Requires, Dependency{Name: "a", Flags: SenseEqual, Version: "1\n"}},
		{Requires, Dependency{Name: "a", Version: "1"}}, // version without comparison
		{DepKind(99), Dependency{Name: "a"}},
	} {
		if err := p.AddDependency(tc.kind, tc.d); err == nil {
			t.Errorf("AddDependency(%s, %+v) accepted", tc.kind, tc.d)
		}
	}
	must(t, p.AddDependency(Conflicts, Dependency{Name: "(a and b)"}))
}

func requireStrings(p *Package) []string {
	var s []string
	for _, d := range p.Dependencies(Requires) {
		s = append(s, d.String())
	}
	return s
}

func TestRPMLibFeaturesOnWrite(t *testing.T) {
	for _, fx := range formats(t) {
		t.Run(fx.Name, func(t *testing.T) {
			p, _ := openFixture(t, fx)
			must(t, p.Set(FieldVersion, "1.5~rc1"))
			must(t, p.AddDependency(Conflicts, Dependency{Name: "x", Flags: SenseLess, Version: "2^git1"}))
			must(t, p.AddDependency(Recommends, Dependency{Name: "(a if b)"}))
			out, _ := writePkg(t, p, WriteOptions{})
			q, err := Read(bytes.NewReader(out))
			must(t, err)
			req := q.Dependencies(Requires)
			for _, want := range []Dependency{
				{Name: "rpmlib(TildeInVersions)", Flags: SenseRPMLib | SenseLess | SenseEqual, Version: "4.10.0-1"},
				{Name: "rpmlib(CaretInVersions)", Flags: SenseRPMLib | SenseLess | SenseEqual, Version: "4.15.0-1"},
				{Name: "rpmlib(RichDependencies)", Flags: SenseRPMLib | SenseLess | SenseEqual, Version: "4.12.0-1"},
			} {
				if !slices.Contains(req, want) {
					t.Errorf("requires lack %+v: %q", want, requireStrings(q))
				}
			}
			// Writing again adds nothing.
			n := len(req)
			out2, _ := writePkg(t, q, WriteOptions{})
			if !bytes.Equal(out, out2) || len(q.Dependencies(Requires)) != n {
				t.Error("second write changed the package")
			}
			rpmtest.InstallTest(t, saveRPM(t, out))
		})
	}
	// An unmodified package is passed through as it is.
	p, in := openFixture(t, formats(t)[0])
	if out, _ := writePkg(t, p, WriteOptions{}); !bytes.Equal(in, out) {
		t.Error("unmodified package changed")
	}
}

func TestSourcePackages(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	if p.IsSource() {
		t.Fatal("binary fixture reported as source")
	}
	for _, tc := range []struct {
		name string
		edit func(p *Package)
		want string
	}{
		{"no SOURCERPM", func(p *Package) { p.Header.Delete(TagSourceRPM) }, "remeta-fixture-1.4.2-3.fx.src.rpm"},
		{"SOURCEPACKAGE", func(p *Package) { p.Header.SetInt32s(TagSourcePackage, 1) }, "remeta-fixture-1.4.2-3.fx.src.rpm"},
		{"lead type", func(p *Package) { binary.BigEndian.PutUint16(p.lead[6:8], 1) }, "remeta-fixture-1.4.2-3.fx.src.rpm"},
		{"NOSOURCE", func(p *Package) { p.Header.Delete(TagSourceRPM); p.Header.SetInt32s(TagNoSource, 0) }, "remeta-fixture-1.4.2-3.fx.nosrc.rpm"},
		{"NOPATCH", func(p *Package) { p.Header.Delete(TagSourceRPM); p.Header.SetInt32s(TagNoPatch, 0) }, "remeta-fixture-1.4.2-3.fx.nosrc.rpm"},
	} {
		p, _ := openFixture(t, formats(t)[0])
		tc.edit(p)
		if !p.IsSource() {
			t.Errorf("%s: not a source package", tc.name)
		}
		if got, err := p.SafeFilename(); got != tc.want || err != nil || p.Filename() != tc.want {
			t.Errorf("%s: SafeFilename = %q, %v", tc.name, got, err)
		}
	}
}

func TestSafeFilename(t *testing.T) {
	for _, tc := range []struct {
		tag Tag
		v   string
	}{
		{TagArch, "x/../../../../PWNED"},
		{TagArch, ""},
		{TagName, "../../escaped"},
		{TagName, ".."},
		{TagVersion, "a\\b"},
		{TagRelease, "1\n"},
		{TagRelease, ".x"},
	} {
		p, _ := openFixture(t, formats(t)[0])
		must(t, p.Header.SetStrings(tc.tag, TypeString, tc.v))
		if got, err := p.SafeFilename(); err == nil {
			t.Errorf("tag %d = %q: SafeFilename = %q", tc.tag, tc.v, got)
		}
	}
}

func TestUnsetSourceRPM(t *testing.T) {
	for _, fx := range formats(t) {
		p, _ := openFixture(t, fx)
		if err := p.Unset(FieldSourceRPM); err == nil || !strings.Contains(err.Error(), "source package") {
			t.Errorf("%s: Unset(sourcerpm) of a binary package = %v", fx.Name, err)
		}
		if err := p.Set(FieldSourceRPM, ""); err == nil {
			t.Errorf("%s: empty sourcerpm accepted", fx.Name)
		}
		// A source package may lose it (and its SOURCENEVR).
		p.Header.SetInt32s(TagSourcePackage, 1)
		must(t, p.Unset(FieldSourceRPM))
		if p.Header.Has(TagSourceRPM) || p.Header.Has(TagSourceNEVR) {
			t.Errorf("%s: SOURCERPM/SOURCENEVR left behind", fx.Name)
		}
	}
}

func TestSourceNEVREpoch(t *testing.T) {
	var v6 rpmtest.Fixture
	for _, fx := range formats(t) {
		if fx.Format == 6 {
			v6 = fx
		}
	}
	p, _ := openFixture(t, v6)
	for _, tc := range []struct {
		edit func()
		srpm string
		want string
	}{
		{func() {}, "a-1-2.src.rpm", "a-2:1-2"},
		{func() { p.ClearEpoch() }, "a-b-1.0-2.fc40.src.rpm", "a-b-1.0-2.fc40"},
		{func() { p.SetEpoch(7) }, "x-1-1.nosrc.rpm", "x-7:1-1"},
	} {
		tc.edit()
		must(t, p.Set(FieldSourceRPM, tc.srpm))
		if got := p.Header.String(TagSourceNEVR); got != tc.want {
			t.Errorf("%s: SOURCENEVR = %q, want %q", tc.srpm, got, tc.want)
		}
	}
	for _, bad := range []string{"junk", "a-1.src.rpm", "a-1-2.rpm", "-1-2.src.rpm", "a--2.src.rpm", "a-1-.src.rpm"} {
		if err := p.Set(FieldSourceRPM, bad); err == nil {
			t.Errorf("sourcerpm %q accepted on a v6 package", bad)
		}
	}
}

func TestEncodeLimits(t *testing.T) {
	h := newHeader(tagHeaderImmutable)
	for i := range maxIndexEntries - 1 {
		h.SetInt32s(Tag(2000+i), 1)
	}
	if _, err := h.Encode(); err != nil {
		t.Fatalf("%d entries: %v", maxIndexEntries, err)
	}
	h.SetInt32s(1, 1)
	if _, err := h.Encode(); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Errorf("too many entries: %v", err)
	}

	sig := newHeader(tagHeaderSignatures)
	for i := range 32 {
		sig.SetInt32s(Tag(2000+i), 1)
	}
	if _, err := sig.Encode(); err == nil {
		t.Error("33-entry signature header accepted")
	}
	sig = newHeader(tagHeaderSignatures)
	sig.SetBin(SigTagRSA, make([]byte, maxSigDataLength))
	if _, err := sig.Encode(); err == nil {
		t.Error("oversized signature header accepted")
	}

	empty := newHeader(tagHeaderImmutable)
	empty.SetBin(5000, nil)
	if _, err := empty.Encode(); err == nil {
		t.Error("entry with count 0 accepted")
	}
}

// A description bigger than rpm's header data limit makes Write fail
// before writing anything, rather than produce a package rpm (and Read)
// refuses.
func TestWriteOversizedHeader(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates 256 MiB")
	}
	p, _ := openFixture(t, formats(t)[0])
	must(t, p.Set(FieldDescription, strings.Repeat("x", maxDataLength)))
	var buf bytes.Buffer
	if _, err := p.Write(t.Context(), &buf, WriteOptions{}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("Write = %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes", buf.Len())
	}
}
