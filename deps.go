package remeta

import (
	"errors"
	"fmt"
	"regexp"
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

// ParseDependency parses "name" or "name OP version" (OP one of < <= = ==
// >= >). Spaces around OP are optional, but only an operator outside
// parentheses counts: "font(:lang=en)" is a name. A string starting with
// '(' is a rich (boolean) dependency such as "(foo if bar)"; it is checked
// and stored whole, as rpmbuild does.
func ParseDependency(s string) (Dependency, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Dependency{}, errors.New("empty dependency")
	}
	if isRich(s) {
		if err := parseRich(s); err != nil {
			return Dependency{}, err
		}
		return Dependency{Name: s}, nil
	}
	i, depth := -1, 0
scan:
	for j, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				break scan
			}
		case '<', '>', '=':
			if depth == 0 {
				i = j
				break scan
			}
		}
	}
	if depth < 0 || (i < 0 && depth != 0) {
		return Dependency{}, fmt.Errorf("dependency %q has unbalanced parentheses", s)
	}
	if i < 0 {
		if err := validateDepName(s); err != nil {
			return Dependency{}, fmt.Errorf("invalid dependency %q: %w", s, err)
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
	flags, err := parseOp(opStr)
	if err != nil {
		return Dependency{}, fmt.Errorf("dependency %q: %w", s, err)
	}
	if ver == "" {
		return Dependency{}, fmt.Errorf("dependency %q: missing version", s)
	}
	if err := validateDepName(name); err != nil {
		return Dependency{}, fmt.Errorf("invalid dependency %q: %w", s, err)
	}
	if err := validateEVR(ver); err != nil {
		return Dependency{}, fmt.Errorf("invalid dependency %q: %w", s, err)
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

// AddDependency appends d unless the package already has a dependency
// with the same name, comparison and version (other flag bits, such as
// those rpmbuild sets on generated dependencies, are ignored). d is
// checked the way rpmbuild checks spec file dependencies.
func (p *Package) AddDependency(kind DepKind, d Dependency) error {
	if _, ok := depTagMap[kind]; !ok {
		return fmt.Errorf("unknown dependency kind %d", kind)
	}
	if err := validateDependency(kind, d); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	deps := p.Dependencies(kind)
	if slices.ContainsFunc(deps, func(e Dependency) bool {
		return e.Name == d.Name && e.Flags&SenseMask == d.Flags&SenseMask && e.Version == d.Version
	}) {
		return nil
	}
	return p.SetDependencies(kind, append(deps, d))
}

// IsAutomatic reports whether d looks like a dependency rpmbuild added by
// itself rather than one written in the spec file: rpmlib() requirements,
// scriptlet interpreters, dependency-generator output (sonames, rtld, file
// interpreters, ...), config(name), and the package's own "name = EVR" and
// "name(isa) = EVR" provides, where isa is an rpm ISA marker such as
// "x86-64" (so "name(plugin) = 1" written in a spec file is not automatic).
func (p *Package) IsAutomatic(kind DepKind, d Dependency) bool {
	if d.Flags&senseAutomatic != 0 || strings.HasPrefix(d.Name, "rpmlib(") {
		return true
	}
	name := p.Name()
	if d.Name == "config("+name+")" {
		return true
	}
	if kind == Provides && d.Flags&SenseMask == SenseEqual {
		if d.Name == name {
			return true
		}
		if isISAProvide(name, d.Name) && (sameEVR(d.Version, p.EVR()) || sameEVR(d.Version, p.origEVR)) {
			return true
		}
	}
	return false
}

// isaPattern matches the ISA markers rpmbuild puts in "name(isa)"
// provides: %{_isa} is "(%{__isa_name}-%{__isa_bits})", e.g. "x86-64",
// "aarch-64", "ppc-64", "x86-32", "armv7hl-32".
var isaPattern = regexp.MustCompile(`^[a-z0-9_]+-(32|64)$`)

// isISAProvide reports whether dep is name(isa).
func isISAProvide(name, dep string) bool {
	inner, ok := strings.CutPrefix(dep, name+"(")
	if !ok {
		return false
	}
	inner, ok = strings.CutSuffix(inner, ")")
	return ok && isaPattern.MatchString(inner)
}

// sameEVR reports whether dependency version v is evr, allowing v to omit
// evr's epoch.
func sameEVR(v, evr string) bool {
	if v == evr {
		return true
	}
	_, vr, ok := strings.Cut(evr, ":")
	return ok && v == vr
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
