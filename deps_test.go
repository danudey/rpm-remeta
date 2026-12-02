package remeta

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestParseDependencyTable(t *testing.T) {
	for _, tc := range []struct {
		in    string
		name  string
		flags DepFlags
		ver   string
	}{
		{"foo", "foo", 0, ""},
		{"  foo  ", "foo", 0, ""},
		{"foo < 1", "foo", SenseLess, "1"},
		{"foo <= 1", "foo", SenseLess | SenseEqual, "1"},
		{"foo =< 1", "foo", SenseLess | SenseEqual, "1"},
		{"foo = 1", "foo", SenseEqual, "1"},
		{"foo == 1", "foo", SenseEqual, "1"},
		{"foo >= 1", "foo", SenseGreater | SenseEqual, "1"},
		{"foo => 1", "foo", SenseGreater | SenseEqual, "1"},
		{"foo > 1", "foo", SenseGreater, "1"},
		{"foo>1", "foo", SenseGreater, "1"},
		{"foo\t>=\t1", "foo", SenseGreater | SenseEqual, "1"},
		{"foo >= 3:1.2~rc1^git-0.1.el9", "foo", SenseGreater | SenseEqual, "3:1.2~rc1^git-0.1.el9"},
		{"perl(File::Spec) >= 3.4", "perl(File::Spec)", SenseGreater | SenseEqual, "3.4"},
		{"libc.so.6(GLIBC_2.34)(64bit)", "libc.so.6(GLIBC_2.34)(64bit)", 0, ""},
		{"/usr/bin/python3", "/usr/bin/python3", 0, ""},
		{"pkgconfig(glib-2.0) >= 2.56", "pkgconfig(glib-2.0)", SenseGreater | SenseEqual, "2.56"},
		{"bundled(golang(golang.org/x/sys)) = 0.1", "bundled(golang(golang.org/x/sys))", SenseEqual, "0.1"},
		{"a,b", "a,b", 0, ""}, // commas are not separators
	} {
		d, err := ParseDependency(tc.in)
		if err != nil {
			t.Errorf("ParseDependency(%q): %v", tc.in, err)
			continue
		}
		if d.Name != tc.name || d.Flags != tc.flags || d.Version != tc.ver {
			t.Errorf("ParseDependency(%q) = %+v", tc.in, d)
		}
		// String() output parses back to the same dependency.
		if d2, err := ParseDependency(d.String()); err != nil || d2 != d {
			t.Errorf("round trip of %q: %+v, %v", d.String(), d2, err)
		}
	}
	for _, bad := range []string{
		"", "   ", "foo bar", "foo >=", "foo >= ", ">= 1", " = 1",
		"foo >= 1 2", "foo <> 1", "foo >== 1", "foo =>= 1", "foo => <= 1", "foo !~ 1",
	} {
		if d, err := ParseDependency(bad); err == nil {
			t.Errorf("ParseDependency(%q) = %+v, want error", bad, d)
		}
	}
}

func TestDependencyString(t *testing.T) {
	for _, tc := range []struct {
		d    Dependency
		want string
	}{
		{Dependency{Name: "a"}, "a"},
		{Dependency{Name: "a", Flags: SenseEqual}, "a"}, // no version: no operator
		{Dependency{Name: "a", Version: "1"}, "a"},      // no operator: no version
		{Dependency{Name: "a", Flags: SenseRPMLib | SenseLess | SenseEqual, Version: "4"}, "a <= 4"},
		{Dependency{Name: "a", Flags: SenseGreater | SenseFindRequires, Version: "4"}, "a > 4"},
	} {
		if got := tc.d.String(); got != tc.want {
			t.Errorf("%+v.String() = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// withoutRPMLib drops rpmlib() entries, whose set depends on the format.
func withoutRPMLib(deps []string) []string {
	return slices.DeleteFunc(slices.Clone(deps), func(d string) bool { return strings.HasPrefix(d, "rpmlib(") })
}

func TestDepKindString(t *testing.T) {
	want := []string{"requires", "provides", "conflicts", "obsoletes", "recommends", "suggests", "supplements", "enhances"}
	for i, k := range DepKinds {
		if k.String() != want[i] {
			t.Errorf("%d: %q", i, k.String())
		}
	}
	if DepKind(99).String() != "DepKind(99)" {
		t.Error(DepKind(99).String())
	}
}

func TestFixtureDependencies(t *testing.T) {
	want := map[DepKind][]string{
		Requires: {
			"/bin/sh", "/bin/sh", "/bin/sh", "config(remeta-fixture) = 2:1.4.2-3.fx",
			"explicitdep >= 2.0", "libplain", "perl(File::Spec)",
		},
		Provides:    {"config(remeta-fixture) = 2:1.4.2-3.fx", "remeta-compat = 1.4", "remeta-fixture = 2:1.4.2-3.fx", "remeta-fixture(x86-64) = 2:1.4.2-3.fx", "virtual-thing"},
		Conflicts:   {"badthing", "oldthing < 1.0"},
		Obsoletes:   {"remeta-old < 1.4.2"},
		Recommends:  {"recommended-pkg"},
		Suggests:    {"suggested-pkg >= 3"},
		Supplements: {"supplemented-pkg"},
		Enhances:    {"enhanced-pkg"},
	}
	for _, fx := range formats(t) {
		p, _ := openFixture(t, fx)
		for k, w := range want {
			if got := withoutRPMLib(depStrings(p, k)); !slices.Equal(got, w) {
				t.Errorf("%s %s:\n got %q\nwant %q", fx.Name, k, got, w)
			}
		}
	}
}

func TestIsAutomaticOnFixture(t *testing.T) {
	type key struct {
		kind DepKind
		dep  string
	}
	// Which fixture deps rpmbuild generated vs. the spec file declared.
	want := map[key]bool{
		{Requires, "/bin/sh post"}:           false, // Requires(post) in spec
		{Requires, "/bin/sh interp"}:         true,
		{Requires, "/bin/sh auto"}:           true, // from the script's #!
		{Requires, "config(remeta-fixture)"}: true,
		{Requires, "explicitdep"}:            false,
		{Requires, "libplain"}:               false,
		{Requires, "perl(File::Spec)"}:       false,
		{Provides, "config(remeta-fixture)"}: true,
		{Provides, "remeta-fixture"}:         true,
		{Provides, "remeta-fixture(x86-64)"}: true,
		{Provides, "remeta-compat"}:          false,
		{Provides, "virtual-thing"}:          false,
		{Conflicts, "badthing"}:              false,
		{Conflicts, "oldthing"}:              false,
		{Obsoletes, "remeta-old"}:            false,
		{Recommends, "recommended-pkg"}:      false,
		{Suggests, "suggested-pkg"}:          false,
		{Supplements, "supplemented-pkg"}:    false,
		{Enhances, "enhanced-pkg"}:           false,
	}
	for _, fx := range formats(t) {
		p, _ := openFixture(t, fx)
		seen := 0
		for _, k := range DepKinds {
			for _, d := range p.Dependencies(k) {
				name := d.Name
				if name == "/bin/sh" {
					switch {
					case d.Flags&SenseInterp != 0:
						name += " interp"
					case d.Flags&SenseFindRequires != 0:
						name += " auto"
					default:
						name += " post"
					}
				}
				w, ok := want[key{k, name}]
				if strings.HasPrefix(name, "rpmlib(") {
					// The set differs between v4 and v6; all are automatic.
					w, ok = true, true
					seen--
				}
				if !ok {
					t.Errorf("%s: unexpected %s %q (flags %#x)", fx.Name, k, d, d.Flags)
					continue
				}
				seen++
				if got := p.IsAutomatic(k, d); got != w {
					t.Errorf("%s: IsAutomatic(%s, %q flags %#x) = %v", fx.Name, k, d, d.Flags, got)
				}
			}
		}
		if seen != len(want) {
			t.Errorf("%s: checked %d deps, want %d", fx.Name, seen, len(want))
		}
	}
}

func TestIsAutomaticRules(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	for _, tc := range []struct {
		kind DepKind
		d    Dependency
		want bool
	}{
		{Requires, Dependency{Name: "rpmlib(Foo)"}, true}, // by name even without flag
		{Requires, Dependency{Name: "x", Flags: SenseFindProvides}, true},
		{Requires, Dependency{Name: "x", Flags: SenseConfig}, true},
		{Conflicts, Dependency{Name: "config(remeta-fixture)"}, true},
		{Provides, Dependency{Name: "remeta-fixture"}, false}, // unversioned: user-written
		{Provides, Dependency{Name: "remeta-fixture", Flags: SenseGreater | SenseEqual, Version: "1"}, false},
		{Requires, Dependency{Name: "remeta-fixture", Flags: SenseEqual, Version: "1"}, false}, // only Provides
		{Provides, Dependency{Name: "remeta-fixture(", Flags: SenseEqual, Version: "1"}, false},
		{Provides, Dependency{Name: "remeta-fixture-devel", Flags: SenseEqual, Version: "1"}, false},
		{Provides, Dependency{Name: "remeta-fixture(aarch-64)", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}, true},
		{Provides, Dependency{Name: "remeta-fixture(aarch-64)", Flags: SenseEqual, Version: "1.4.2-3.fx"}, true},
		// name(...) is only automatic for an ISA marker and the own EVR.
		{Provides, Dependency{Name: "remeta-fixture(aarch-64)", Flags: SenseEqual, Version: "1"}, false},
		{Provides, Dependency{Name: "remeta-fixture(module::Foo)", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}, false},
		{Provides, Dependency{Name: "remeta-fixture(plugin)", Flags: SenseEqual, Version: "2:1.4.2-3.fx"}, false},
	} {
		if got := p.IsAutomatic(tc.kind, tc.d); got != tc.want {
			t.Errorf("IsAutomatic(%s, %+v) = %v", tc.kind, tc.d, got)
		}
	}
}

func TestClearDependenciesOnFixture(t *testing.T) {
	// What '*' keeps, per kind.
	kept := map[DepKind][]string{
		Requires: {"/bin/sh", "/bin/sh", "config(remeta-fixture) = 2:1.4.2-3.fx"},
		Provides: {"config(remeta-fixture) = 2:1.4.2-3.fx", "remeta-fixture = 2:1.4.2-3.fx", "remeta-fixture(x86-64) = 2:1.4.2-3.fx"},
	}
	for _, fx := range formats(t) {
		for _, k := range DepKinds {
			t.Run(fmt.Sprint(fx.Name, "/", k), func(t *testing.T) {
				p, _ := openFixture(t, fx)
				before := len(p.Dependencies(k))
				removed, n, err := p.ClearDependencies(k)
				must(t, err)
				all := depStrings(p, k)
				got := withoutRPMLib(all)
				if !slices.Equal(got, kept[k]) {
					t.Errorf("kept %q, want %q", got, kept[k])
				}
				if k == Requires && len(all) == len(got) {
					t.Error("rpmlib() requirements were removed")
				}
				if n != len(all) || removed != before-n {
					t.Errorf("removed %d kept %d (had %d)", removed, n, before)
				}
				// Clearing again is a no-op.
				if r, _, _ := p.ClearDependencies(k); r != 0 {
					t.Errorf("second clear removed %d", r)
				}
				// A kind with nothing left has no tags at all.
				if len(got) == 0 {
					tags := depTagMap[k]
					if p.Header.Has(tags.name) || p.Header.Has(tags.flags) || p.Header.Has(tags.version) {
						t.Error("empty dependency set left tags behind")
					}
				}
			})
		}
	}
}

func TestAddRemoveDependency(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	d := Dependency{Name: "new", Flags: SenseGreater, Version: "1"}
	must(t, p.AddDependency(Conflicts, d))
	must(t, p.AddDependency(Conflicts, d)) // duplicate ignored
	// Same name, different version: a separate entry.
	must(t, p.AddDependency(Conflicts, Dependency{Name: "new", Flags: SenseLess, Version: "0.5"}))
	if got := depStrings(p, Conflicts); !slices.Equal(got, []string{"badthing", "new < 0.5", "new > 1", "oldthing < 1.0"}) {
		t.Errorf("conflicts = %q", got)
	}
	// Remove takes out every entry with the name.
	n, err := p.RemoveDependency(Conflicts, "new")
	must(t, err)
	if n != 2 {
		t.Errorf("removed %d", n)
	}
	if n, _ := p.RemoveDependency(Conflicts, "absent"); n != 0 {
		t.Errorf("removed %d absent", n)
	}
	// Removing by name includes automatic entries.
	if n, _ := p.RemoveDependency(Requires, "/bin/sh"); n != 3 {
		t.Errorf("removed %d /bin/sh", n)
	}
	// Add to a kind the package doesn't have yet.
	p.Header.Delete(TagEnhanceName)
	p.Header.Delete(TagEnhanceFlags)
	p.Header.Delete(TagEnhanceVersion)
	must(t, p.AddDependency(Enhances, Dependency{Name: "e"}))
	if got := depStrings(p, Enhances); !slices.Equal(got, []string{"e"}) {
		t.Errorf("enhances = %q", got)
	}
}

func TestSetDependenciesErrors(t *testing.T) {
	p, _ := openFixture(t, formats(t)[0])
	if err := p.SetDependencies(DepKind(99), []Dependency{{Name: "x"}}); err == nil {
		t.Error("unknown kind accepted")
	}
	if err := p.SetDependencies(Requires, []Dependency{{Name: ""}}); err == nil {
		t.Error("empty name accepted")
	}
	if err := p.SetDependencies(Requires, []Dependency{{Name: "a\x00b"}}); err == nil {
		t.Error("NUL in name accepted")
	}
}
