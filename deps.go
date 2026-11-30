package remeta

import (
	"fmt"
	"slices"
	"strings"
)

// DepKind selects a dependency set.
type DepKind int

// Dependency kinds.
const (
	Requires DepKind = iota
	Provides
	Conflicts
	Obsoletes
	Recommends
	Suggests
	Supplements
	Enhances
)

type depTags struct{ name, flags, version Tag }

var depTagMap = map[DepKind]depTags{
	Requires:    {TagRequireName, TagRequireFlags, TagRequireVersion},
	Provides:    {TagProvideName, TagProvideFlags, TagProvideVersion},
	Conflicts:   {TagConflictName, TagConflictFlags, TagConflictVersion},
	Obsoletes:   {TagObsoleteName, TagObsoleteFlags, TagObsoleteVersion},
	Recommends:  {TagRecommendName, TagRecommendFlags, TagRecommendVersion},
	Suggests:    {TagSuggestName, TagSuggestFlags, TagSuggestVersion},
	Supplements: {TagSupplementName, TagSupplementFlags, TagSupplementVersion},
	Enhances:    {TagEnhanceName, TagEnhanceFlags, TagEnhanceVersion},
}

var depKindNames = []string{"requires", "provides", "conflicts", "obsoletes", "recommends", "suggests", "supplements", "enhances"}

// DepKinds lists every dependency kind.
var DepKinds = []DepKind{Requires, Provides, Conflicts, Obsoletes, Recommends, Suggests, Supplements, Enhances}

func (k DepKind) String() string {
	if int(k) < len(depKindNames) {
		return depKindNames[k]
	}
	return fmt.Sprintf("DepKind(%d)", int(k))
}

// DepFlags are rpm's RPMSENSE_* flags.
type DepFlags uint32

// Comparison flags.
const (
	SenseLess    DepFlags = 1 << 1
	SenseGreater DepFlags = 1 << 2
	SenseEqual   DepFlags = 1 << 3
	SenseMask             = SenseLess | SenseGreater | SenseEqual
)

// Flags rpmbuild sets on dependencies it adds by itself.
const (
	SenseInterp       DepFlags = 1 << 8  // scriptlet interpreter
	SenseFindRequires DepFlags = 1 << 14 // from a dependency generator
	SenseFindProvides DepFlags = 1 << 15 // from a dependency generator
	SenseRPMLib       DepFlags = 1 << 24 // rpmlib(feature) requirement
	SenseConfig       DepFlags = 1 << 28 // config(name) for %config files

	senseAutomatic = SenseInterp | SenseFindRequires | SenseFindProvides | SenseRPMLib | SenseConfig
)

// Dependency is a single dependency entry.
type Dependency struct {
	Name    string
	Flags   DepFlags // comparison plus any other RPMSENSE_* bits (e.g. script context)
	Version string   // "[epoch:]version[-release]", empty when unversioned
}

func (f DepFlags) op() string {
	switch f & SenseMask {
	case SenseLess:
		return "<"
	case SenseLess | SenseEqual:
		return "<="
	case SenseEqual:
		return "="
	case SenseGreater | SenseEqual:
		return ">="
	case SenseGreater:
		return ">"
	default:
		return ""
	}
}

// String formats the dependency as rpm does ("name >= 1.0").
func (d Dependency) String() string {
	if op := d.Flags.op(); op != "" && d.Version != "" {
		return d.Name + " " + op + " " + d.Version
	}
	return d.Name
}

// ParseDependency parses "name", "name OP version" (OP one of < <= = == >=
// >). Spaces around OP are optional.
func ParseDependency(s string) (Dependency, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexAny(s, "<>=")
	if i < 0 {
		if s == "" || strings.ContainsAny(s, " \t") {
			return Dependency{}, fmt.Errorf("invalid dependency %q", s)
		}
		return Dependency{Name: s}, nil
	}
	name := strings.TrimSpace(s[:i])
	rest := s[i:]
	j := strings.IndexFunc(rest, func(r rune) bool { return !strings.ContainsRune("<>=", r) })
	if j < 0 {
		return Dependency{}, fmt.Errorf("dependency %q: missing version", s)
	}
	opStr, ver := rest[:j], strings.TrimSpace(rest[j:])
	var flags DepFlags
	switch opStr {
	case "<":
		flags = SenseLess
	case "<=", "=<":
		flags = SenseLess | SenseEqual
	case "=", "==":
		flags = SenseEqual
	case ">=", "=>":
		flags = SenseGreater | SenseEqual
	case ">":
		flags = SenseGreater
	default:
		return Dependency{}, fmt.Errorf("dependency %q: unknown operator %q", s, opStr)
	}
	if name == "" || strings.ContainsAny(name, " \t") || ver == "" || strings.ContainsAny(ver, " \t") {
		return Dependency{}, fmt.Errorf("invalid dependency %q", s)
	}
	return Dependency{Name: name, Flags: flags, Version: ver}, nil
}

// Dependencies returns the dependencies of the given kind.
func (p *Package) Dependencies(kind DepKind) []Dependency {
	t := depTagMap[kind]
	names := p.Header.Get(t.name).Strings()
	flags := p.Header.Get(t.flags).Ints()
	vers := p.Header.Get(t.version).Strings()
	out := make([]Dependency, len(names))
	for i, n := range names {
		out[i].Name = n
		if i < len(flags) {
			out[i].Flags = DepFlags(flags[i])
		}
		if i < len(vers) {
			out[i].Version = vers[i]
		}
	}
	return out
}

// SetDependencies replaces all dependencies of the given kind.
func (p *Package) SetDependencies(kind DepKind, deps []Dependency) error {
	t, ok := depTagMap[kind]
	if !ok {
		return fmt.Errorf("unknown dependency kind %d", kind)
	}
	if len(deps) == 0 {
		p.Header.Delete(t.name)
		p.Header.Delete(t.flags)
		p.Header.Delete(t.version)
		return nil
	}
	names := make([]string, len(deps))
	vers := make([]string, len(deps))
	flags := make([]uint32, len(deps))
	for i, d := range deps {
		if d.Name == "" {
			return fmt.Errorf("%s: empty dependency name", kind)
		}
		names[i], vers[i], flags[i] = d.Name, d.Version, uint32(d.Flags)
	}
	if err := p.Header.SetStrings(t.name, TypeStringArray, names...); err != nil {
		return err
	}
	if err := p.Header.SetStrings(t.version, TypeStringArray, vers...); err != nil {
		return err
	}
	p.Header.SetInt32s(t.flags, flags...)
	return nil
}

// AddDependency appends d unless an identical dependency already exists.
func (p *Package) AddDependency(kind DepKind, d Dependency) error {
	deps := p.Dependencies(kind)
	if slices.Contains(deps, d) {
		return nil
	}
	return p.SetDependencies(kind, append(deps, d))
}

// IsAutomatic reports whether d looks like a dependency rpmbuild added by
// itself rather than one written in the spec file: rpmlib() requirements,
// scriptlet interpreters, dependency-generator output (sonames, rtld, file
// interpreters, ...), config(name), and the package's own "name" and
// "name(arch)" provides.
func (p *Package) IsAutomatic(kind DepKind, d Dependency) bool {
	if d.Flags&senseAutomatic != 0 || strings.HasPrefix(d.Name, "rpmlib(") {
		return true
	}
	name := p.Name()
	if d.Name == "config("+name+")" {
		return true
	}
	if kind == Provides && d.Flags&SenseMask == SenseEqual {
		if d.Name == name || (strings.HasPrefix(d.Name, name+"(") && strings.HasSuffix(d.Name, ")")) {
			return true
		}
	}
	return false
}

// ClearDependencies removes every dependency of the given kind except the
// ones IsAutomatic reports, which must be removed explicitly by name. It
// returns the number removed and the number kept.
func (p *Package) ClearDependencies(kind DepKind) (removed, kept int, err error) {
	deps := p.Dependencies(kind)
	keep := slices.DeleteFunc(slices.Clone(deps), func(d Dependency) bool { return !p.IsAutomatic(kind, d) })
	removed = len(deps) - len(keep)
	if removed == 0 {
		return 0, len(keep), nil
	}
	return removed, len(keep), p.SetDependencies(kind, keep)
}

// RemoveDependency removes every dependency of the given kind named name
// (automatic or not) and returns how many were removed.
func (p *Package) RemoveDependency(kind DepKind, name string) (int, error) {
	deps := p.Dependencies(kind)
	kept := slices.DeleteFunc(slices.Clone(deps), func(d Dependency) bool { return d.Name == name })
	n := len(deps) - len(kept)
	if n == 0 {
		return 0, nil
	}
	return n, p.SetDependencies(kind, kept)
}
