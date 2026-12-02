package remeta

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

// openFixture parses a fixture from memory and returns it with its bytes.
func openFixture(t *testing.T, f rpmtest.Fixture) (*Package, []byte) {
	t.Helper()
	b, err := os.ReadFile(f.Path)
	must(t, err)
	p, err := Read(bytes.NewReader(b))
	must(t, err)
	return p, b
}

// v4 and v6 unsigned fixtures, for tests that don't care about signatures.
func formats(t *testing.T) []rpmtest.Fixture {
	var out []rpmtest.Fixture
	for _, f := range rpmtest.Fixtures(t) {
		if !f.Signed() {
			out = append(out, f)
		}
	}
	return out
}

func TestFixtureMetadata(t *testing.T) {
	for _, f := range rpmtest.Fixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			p, _ := openFixture(t, f)
			if p.FormatVersion() != f.Format {
				t.Errorf("FormatVersion = %d, want %d", p.FormatVersion(), f.Format)
			}
			if p.Signed() != f.Signed() {
				t.Errorf("Signed = %v", p.Signed())
			}
			if p.Modified() {
				t.Error("freshly read package reports Modified")
			}
			if e, ok := p.Epoch(); !ok || e != rpmtest.FixtureEpoch {
				t.Errorf("Epoch = %d, %v", e, ok)
			}
			for _, c := range [][2]string{
				{p.Name(), rpmtest.FixtureName},
				{p.Version(), rpmtest.FixtureVersion},
				{p.Release(), rpmtest.FixtureRelease},
				{p.Arch(), rpmtest.FixtureArch},
				{p.EVR(), rpmtest.FixtureEVR},
				{p.NEVR(), "remeta-fixture-2:1.4.2-3.fx"},
				{p.NEVRA(), "remeta-fixture-2:1.4.2-3.fx.x86_64"},
				{p.Filename(), "remeta-fixture-1.4.2-3.fx.x86_64.rpm"},
				{p.Get(FieldVendor), "Example Vendor"},
				{p.Get(FieldGroup), "Development/Tools"},
				{p.Get(FieldBuildHost), "fixture.example.invalid"},
				{p.Get(FieldDistURL), ""},
			} {
				if c[0] != c[1] {
					t.Errorf("got %q, want %q", c[0], c[1])
				}
			}
			if bt := p.BuildTime(); bt.Unix() != 1763251200 {
				t.Errorf("BuildTime = %v", bt)
			}
		})
	}
}

func TestSetEveryField(t *testing.T) {
	values := map[string]string{
		"name": "new-name", "version": "9.8~rc1^git", "release": "7.el10_1",
		"summary": "New summary", "description": "Line one\n\nLine three",
		"group": "Applications/Other", "license": "Apache-2.0 AND MIT",
		"vendor": "V", "packager": "P <p@example.invalid>",
		"url": "https://u.invalid", "bugurl": "https://b.invalid",
		"distribution": "D", "disturl": "https://d.invalid", "disttag": "d:2",
		"buildhost": "h.invalid", "sourcerpm": "new-name-9.8-7.src.rpm",
	}
	if len(values) != len(Fields) {
		t.Fatalf("test covers %d fields, package has %d", len(values), len(Fields))
	}
	for _, fx := range formats(t) {
		t.Run(fx.Name, func(t *testing.T) {
			p, _ := openFixture(t, fx)
			for _, f := range Fields {
				must(t, p.Set(f, values[f.Name]))
			}
			if !p.Modified() {
				t.Error("Modified = false after edits")
			}
			// Survives a write/read cycle.
			var buf bytes.Buffer
			_, err := p.Write(t.Context(), &buf, WriteOptions{})
			must(t, err)
			p2, err := Read(bytes.NewReader(buf.Bytes()))
			must(t, err)
			for _, f := range Fields {
				if got := p2.Get(f); got != values[f.Name] {
					t.Errorf("%s = %q, want %q", f.Name, got, values[f.Name])
				}
				if e := p2.Header.Get(f.Tag); e.Type != f.Type {
					t.Errorf("%s stored as type %d, want %d", f.Name, e.Type, f.Type)
				}
			}
			if fx.Format == 6 {
				// SOURCENEVR carries the package's epoch, as rpmbuild writes it.
				if got := p2.Header.String(TagSourceNEVR); got != "new-name-2:9.8-7" {
					t.Errorf("SOURCENEVR = %q", got)
				}
			}
		})
	}
}

func TestSetI18NReplacesEveryLocale(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	must(t, p.Header.SetStrings(TagHeaderI18NTable, TypeStringArray, "C", "de", "fr"))
	must(t, p.Header.SetStrings(TagSummary, TypeI18NString, "C", "de", "fr"))
	p.Header.Delete(TagGroup)

	must(t, p.Set(FieldSummary, "new"))
	if got := p.Header.Get(TagSummary).Strings(); !slices.Equal(got, []string{"new", "new", "new"}) {
		t.Errorf("summary = %q", got)
	}
	// A new I18N field gets one value per locale in the table.
	must(t, p.Set(FieldGroup, "g"))
	if e := p.Header.Get(TagGroup); e.Count != 3 || e.Type != TypeI18NString {
		t.Errorf("group = %+v", e)
	}
}

func TestSourceRPMWithoutSourceNEVR(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	must(t, p.Set(FieldSourceRPM, "x-1-1.src.rpm"))
	if p.Header.Has(TagSourceNEVR) {
		t.Error("SOURCENEVR added to a package that lacked it")
	}
}

func TestIdentifierValidation(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	for _, tc := range []struct {
		f  Field
		v  string
		ok bool
	}{
		{FieldName, "foo-bar", true},
		{FieldName, "perl-File::Spec", false}, // rpmbuild: Illegal char ':'
		{FieldName, "_foo", true},
		{FieldName, "foo%{x}", true},
		{FieldName, "-rf", false},
		{FieldName, ".foo", false},
		{FieldName, "+foo", false},
		{FieldName, "foo..bar", false},
		{FieldName, "foo>=1(bar);x", false},
		{FieldName, "pkgé", false},
		{FieldName, "a\x1bb", false},
		{FieldName, "a\x01b", false},
		{FieldName, "a\\b", false},
		{FieldVersion, "1.0(beta)<2,é", false},
		{FieldVersion, "1..2", false},
		{FieldVersion, ".1", true},
		{FieldVersion, "1/2", false},
		{FieldRelease, "x*?", false},
		{FieldRelease, "_1", true},
		{FieldSummary, "esc\x1b[31mred", false},
		{FieldSummary, "two\nlines", false},
		{FieldSummary, "tab\tok", true},
		{FieldDescription, "two\nlines\tand a tab", true},
		{FieldDescription, "cr\r\n", false},
		{FieldVendor, "bell\a", false},
		{FieldVendor, "c1\u0085", false},
		{FieldVendor, "Ünïcode ok", true},
		{FieldSourceRPM, "", false},
		{FieldName, "foo+bar_baz.1", true},
		{FieldName, "", false},
		{FieldName, "a b", false},
		{FieldName, "a\tb", false},
		{FieldName, "a/b", false},
		{FieldName, "a\nb", false},
		{FieldVersion, "1.0~rc1^20250101", true},
		{FieldVersion, "1-2", false},
		{FieldVersion, "1:2", false},
		{FieldVersion, "", false},
		{FieldRelease, "1.el9_3", true},
		{FieldRelease, "1-2", false},
		{FieldRelease, "1:2", false},
		{FieldRelease, "1 2", false},
		{FieldSummary, "anything goes: here - really / truly", true},
	} {
		err := p.Set(tc.f, tc.v)
		if (err == nil) != tc.ok {
			t.Errorf("Set(%s, %q) error = %v, want ok=%v", tc.f.Name, tc.v, err, tc.ok)
		}
	}
	if err := p.Set(FieldSummary, "nul\x00byte"); err == nil {
		t.Error("NUL byte accepted")
	}
}

func TestUnset(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	for _, f := range Fields {
		err := p.Unset(f)
		if f == FieldSourceRPM {
			// Covered by TestUnsetSourceRPM.
			if err == nil {
				t.Error("Unset(sourcerpm) of a binary package succeeded")
			}
			continue
		}
		if f.Required != (err != nil) {
			t.Errorf("Unset(%s) = %v, required=%v", f.Name, err, f.Required)
		}
		if !f.Required && p.Header.Has(f.Tag) {
			t.Errorf("Unset(%s) left the tag", f.Name)
		}
	}
	// Unsetting an absent field is fine.
	must(t, p.Unset(FieldDistURL))
}

func TestEpochAndBuildTime(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	p.ClearEpoch()
	if _, ok := p.Epoch(); ok || p.EVR() != "1.4.2-3.fx" {
		t.Errorf("after ClearEpoch: EVR %q", p.EVR())
	}
	p.SetEpoch(0) // epoch 0 is distinct from no epoch
	if e, ok := p.Epoch(); !ok || e != 0 || p.EVR() != "0:1.4.2-3.fx" {
		t.Errorf("epoch 0: %d %v %q", e, ok, p.EVR())
	}
	p.SetEpoch(0xffffffff)
	if e, _ := p.Epoch(); e != 0xffffffff {
		t.Errorf("max epoch = %d", e)
	}

	for _, tc := range []struct {
		t  time.Time
		ok bool
	}{
		{time.Unix(0, 0), true},
		{time.Unix(0xffffffff, 0), true},
		{time.Unix(-1, 0), false},
		{time.Unix(0x100000000, 0), false},
	} {
		err := p.SetBuildTime(tc.t)
		if (err == nil) != tc.ok {
			t.Errorf("SetBuildTime(%d) = %v", tc.t.Unix(), err)
		}
		if tc.ok && !p.BuildTime().Equal(tc.t) {
			t.Errorf("BuildTime = %v, want %v", p.BuildTime(), tc.t)
		}
	}
	p.Header.Delete(TagBuildTime)
	if !p.BuildTime().IsZero() {
		t.Error("missing build time should be zero")
	}
}

func depStrings(p *Package, k DepKind) []string {
	var s []string
	for _, d := range p.Dependencies(k) {
		s = append(s, d.String())
	}
	slices.Sort(s)
	return s
}

func TestSyncSelfProvides(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(p *Package)
		provides []string
		requires []string // only config() entries are checked
		changed  int
	}{{
		name:     "no change",
		edit:     func(p *Package) {},
		provides: []string{"config(remeta-fixture) = 2:1.4.2-3.fx", "remeta-compat = 1.4", "remeta-fixture = 2:1.4.2-3.fx", "remeta-fixture(x86-64) = 2:1.4.2-3.fx", "virtual-thing"},
		requires: []string{"config(remeta-fixture) = 2:1.4.2-3.fx"},
	}, {
		name:     "rename",
		edit:     func(p *Package) { must(t, p.Set(FieldName, "other")) },
		provides: []string{"config(other) = 2:1.4.2-3.fx", "other = 2:1.4.2-3.fx", "other(x86-64) = 2:1.4.2-3.fx", "remeta-compat = 1.4", "virtual-thing"},
		requires: []string{"config(other) = 2:1.4.2-3.fx"},
		changed:  4,
	}, {
		name: "new version and release",
		edit: func(p *Package) {
			must(t, p.Set(FieldVersion, "5"))
			must(t, p.Set(FieldRelease, "1"))
		},
		provides: []string{"config(remeta-fixture) = 2:5-1", "remeta-compat = 1.4", "remeta-fixture = 2:5-1", "remeta-fixture(x86-64) = 2:5-1", "virtual-thing"},
		requires: []string{"config(remeta-fixture) = 2:5-1"},
		changed:  4,
	}, {
		name:     "drop epoch",
		edit:     func(p *Package) { p.ClearEpoch() },
		provides: []string{"config(remeta-fixture) = 1.4.2-3.fx", "remeta-compat = 1.4", "remeta-fixture = 1.4.2-3.fx", "remeta-fixture(x86-64) = 1.4.2-3.fx", "virtual-thing"},
		requires: []string{"config(remeta-fixture) = 1.4.2-3.fx"},
		changed:  4,
	}, {
		// A provide that merely starts with the name is not a self-provide,
		// and neither is name(...) unless it is name(isa) = EVR: a spec's
		// own "Provides: name(module::Foo)" (think perl(Foo) in a package
		// called perl) must survive a rename.
		name: "lookalike provides untouched",
		edit: func(p *Package) {
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture-extra", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}))
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture(other)", Flags: SenseEqual, Version: "9"}))
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture(module::Foo)", Flags: SenseEqual, Version: "3"}))
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture(module::Bar)", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}))
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture(aarch-64)", Flags: SenseGreater | SenseEqual, Version: "2:1.4.2-3.fx"}))
			must(t, p.AddDependency(Provides, Dependency{Name: "remeta-fixture(ppc-64)", Flags: SenseEqual, Version: "1"}))
			must(t, p.Set(FieldName, "x"))
		},
		provides: []string{
			"config(x) = 2:1.4.2-3.fx", "remeta-compat = 1.4", "remeta-fixture(aarch-64) >= 2:1.4.2-3.fx",
			"remeta-fixture(module::Bar) = 2:1.4.2-3.fx", "remeta-fixture(module::Foo) = 3", "remeta-fixture(other) = 9",
			"remeta-fixture(ppc-64) = 1", "remeta-fixture-extra = 2:1.4.2-3.fx", "virtual-thing", "x = 2:1.4.2-3.fx", "x(x86-64) = 2:1.4.2-3.fx",
		},
		requires: []string{"config(x) = 2:1.4.2-3.fx"},
		changed:  4,
	}} {
		for _, fx := range formats(t) {
			t.Run(tc.name+"/"+fx.Name, func(t *testing.T) {
				p, _ := openFixture(t, fx)
				tc.edit(p)
				n, err := p.SyncSelfProvides()
				must(t, err)
				if n != tc.changed {
					t.Errorf("changed %d, want %d", n, tc.changed)
				}
				if got := depStrings(p, Provides); !slices.Equal(got, tc.provides) {
					t.Errorf("provides:\n got %q\nwant %q", got, tc.provides)
				}
				var cfg []string
				for _, r := range depStrings(p, Requires) {
					if strings.HasPrefix(r, "config(") {
						cfg = append(cfg, r)
					}
				}
				if !slices.Equal(cfg, tc.requires) {
					t.Errorf("config requires = %q, want %q", cfg, tc.requires)
				}
				// Idempotent.
				if n, _ := p.SyncSelfProvides(); n != 0 && tc.changed == 0 {
					t.Errorf("second sync changed %d", n)
				}
			})
		}
	}
}
