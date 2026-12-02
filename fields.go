package remeta

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Field is an editable textual metadata field of a package.
type Field struct {
	Tag  Tag
	Type TagType
	Name string
	// Required fields cannot be removed.
	Required bool
	// identifier fields (name/version/release) have stricter syntax rules.
	identifier bool
}

// Editable metadata fields. Structural fields (architecture, OS, rpm
// version, payload format, file lists, ...) are deliberately not exposed.
var (
	FieldName         = Field{Tag: TagName, Type: TypeString, Name: "name", Required: true, identifier: true}
	FieldVersion      = Field{Tag: TagVersion, Type: TypeString, Name: "version", Required: true, identifier: true}
	FieldRelease      = Field{Tag: TagRelease, Type: TypeString, Name: "release", Required: true, identifier: true}
	FieldSummary      = Field{Tag: TagSummary, Type: TypeI18NString, Name: "summary", Required: true}
	FieldDescription  = Field{Tag: TagDescription, Type: TypeI18NString, Name: "description", Required: true}
	FieldGroup        = Field{Tag: TagGroup, Type: TypeI18NString, Name: "group"}
	FieldLicense      = Field{Tag: TagLicense, Type: TypeString, Name: "license", Required: true}
	FieldVendor       = Field{Tag: TagVendor, Type: TypeString, Name: "vendor"}
	FieldPackager     = Field{Tag: TagPackager, Type: TypeString, Name: "packager"}
	FieldURL          = Field{Tag: TagURL, Type: TypeString, Name: "url"}
	FieldBugURL       = Field{Tag: TagBugURL, Type: TypeString, Name: "bugurl"}
	FieldDistribution = Field{Tag: TagDistribution, Type: TypeString, Name: "distribution"}
	FieldDistURL      = Field{Tag: TagDistURL, Type: TypeString, Name: "disturl"}
	FieldDistTag      = Field{Tag: TagDistTag, Type: TypeString, Name: "disttag"}
	FieldBuildHost    = Field{Tag: TagBuildHost, Type: TypeString, Name: "buildhost"}
	FieldSourceRPM    = Field{Tag: TagSourceRPM, Type: TypeString, Name: "sourcerpm"}
)

// Fields lists every editable text field.
var Fields = []Field{
	FieldName, FieldVersion, FieldRelease, FieldSummary, FieldDescription,
	FieldGroup, FieldLicense, FieldVendor, FieldPackager, FieldURL,
	FieldBugURL, FieldDistribution, FieldDistURL, FieldDistTag,
	FieldBuildHost, FieldSourceRPM,
}

// Get returns the value of f ("" if absent). For translatable fields the
// first (default locale) value is returned.
func (p *Package) Get(f Field) string { return p.Header.String(f.Tag) }

// Set changes the value of f. Values are checked the way rpmbuild checks
// spec files: name, version and release are restricted to the characters
// rpmbuild accepts, and no field may contain control characters (the
// description may contain newlines and tabs, other fields tabs only).
//
// Setting sourcerpm on an rpm v6 package also updates its SOURCENEVR tag,
// using the package's current epoch.
func (p *Package) Set(f Field, value string) error {
	if err := f.validate(value); err != nil {
		return err
	}
	if f.Tag == TagSourceRPM {
		if err := p.syncSourceNEVR(value); err != nil {
			return err
		}
	}
	if f.Type != TypeI18NString {
		return p.Header.SetStrings(f.Tag, f.Type, value)
	}
	// Translatable strings carry one value per locale in the I18N table.
	// Replace every locale with the new value.
	// The count comes from the I18N table, never from the existing entry
	// alone: its type and count are whatever the input (or a direct header
	// edit) made them. A shorter existing entry keeps its length, so locales
	// without a translation still fall back to the first value.
	n := 1
	if t := p.Header.Get(TagHeaderI18NTable); t != nil && t.Type == TypeStringArray {
		n = int(t.Count)
	}
	if e := p.Header.Get(f.Tag); e != nil && e.Type == TypeI18NString && int(e.Count) < n {
		n = int(e.Count)
	}
	if n > maxI18NLocales {
		return fmt.Errorf("%s: I18N table has %d locales (max %d)", f.Name, n, maxI18NLocales)
	}
	vals := make([]string, n)
	for i := range vals {
		vals[i] = value
	}
	return p.Header.SetStrings(f.Tag, TypeI18NString, vals...)
}

// Unset removes an optional field.
//
// sourcerpm cannot be removed from a binary package: rpm treats a package
// without it as a source package. Removing it also removes SOURCENEVR.
func (p *Package) Unset(f Field) error {
	if f.Required {
		return fmt.Errorf("%s is required and cannot be removed", f.Name)
	}
	if f.Tag == TagSourceRPM && p.Header.Has(TagSourceRPM) && !p.IsSource() {
		return errors.New("sourcerpm cannot be removed from a binary package: rpm would treat the result as a source package")
	}
	p.Header.Delete(f.Tag)
	if f.Tag == TagSourceRPM {
		p.Header.Delete(TagSourceNEVR)
	}
	return nil
}

func (f Field) validate(v string) error {
	switch {
	case f.Tag == TagName:
		return validateName(v)
	case f.identifier:
		return validateVerRel(f.Name, v)
	case f.Tag == TagSourceRPM && v == "":
		return errors.New("sourcerpm must not be empty")
	}
	return validateText(f.Name, v, f.Tag == TagDescription)
}

// syncSourceNEVR keeps rpm v6's SOURCENEVR ("name-[epoch:]version-release"
// of the source package) in step with a new sourcerpm file name.
func (p *Package) syncSourceNEVR(srpm string) error {
	if !p.Header.Has(TagSourceNEVR) {
		return nil
	}
	nvr, ok := strings.CutSuffix(srpm, ".src.rpm")
	if !ok {
		nvr, ok = strings.CutSuffix(srpm, ".nosrc.rpm")
	}
	r := strings.LastIndexByte(nvr, '-')
	v := -1
	if r > 0 {
		v = strings.LastIndexByte(nvr[:r], '-')
	}
	if !ok || v <= 0 || r == len(nvr)-1 || v == r-1 {
		return fmt.Errorf("sourcerpm %q is not of the form NAME-VERSION-RELEASE.src.rpm", srpm)
	}
	nevr := nvr
	if e, ok := p.Epoch(); ok {
		nevr = nvr[:v+1] + strconv.FormatUint(uint64(e), 10) + ":" + nvr[v+1:]
	}
	return p.Header.SetStrings(TagSourceNEVR, TypeString, nevr)
}

// Name returns the package name.
func (p *Package) Name() string { return p.Get(FieldName) }

// Version returns the package version.
func (p *Package) Version() string { return p.Get(FieldVersion) }

// Release returns the package release.
func (p *Package) Release() string { return p.Get(FieldRelease) }

// Arch returns the package architecture (read-only).
func (p *Package) Arch() string { return p.Header.String(TagArch) }

// Epoch returns the package epoch and whether one is set.
func (p *Package) Epoch() (uint32, bool) {
	v := p.Header.Get(TagEpoch).Ints()
	if len(v) == 0 {
		return 0, false
	}
	return uint32(v[0]), true
}

// SetEpoch sets the package epoch.
func (p *Package) SetEpoch(e uint32) { p.Header.SetInt32s(TagEpoch, e) }

// ClearEpoch removes the package epoch.
func (p *Package) ClearEpoch() { p.Header.Delete(TagEpoch) }

// BuildTime returns the recorded build time.
func (p *Package) BuildTime() time.Time {
	v := p.Header.Get(TagBuildTime).Ints()
	if len(v) == 0 {
		return time.Time{}
	}
	return time.Unix(v[0], 0)
}

// SetBuildTime changes the recorded build time.
func (p *Package) SetBuildTime(t time.Time) error {
	u := t.Unix()
	if u < 0 || u > 0xffffffff {
		return fmt.Errorf("build time %v out of range", t)
	}
	p.Header.SetInt32s(TagBuildTime, uint32(u))
	return nil
}

// EVR returns "[epoch:]version-release".
func (p *Package) EVR() string {
	evr := p.Version() + "-" + p.Release()
	if e, ok := p.Epoch(); ok {
		evr = strconv.FormatUint(uint64(e), 10) + ":" + evr
	}
	return evr
}

// NEVR returns "name-[epoch:]version-release".
func (p *Package) NEVR() string { return p.Name() + "-" + p.EVR() }

// NEVRA returns "name-[epoch:]version-release.arch".
func (p *Package) NEVRA() string { return p.NEVR() + "." + p.Arch() }

// Filename returns the conventional file name for the package in its
// current state, e.g. "foo-1.0-1.el9.x86_64.rpm", or "foo-1.0-1.src.rpm"
// ("nosrc.rpm" when sources are left out) for a source package.
//
// The name is built from header values as they are. For a package that
// may not be trustworthy use SafeFilename, which refuses values that could
// make the result escape the directory it is joined to.
func (p *Package) Filename() string {
	return fmt.Sprintf("%s-%s-%s.%s.rpm", p.Name(), p.Version(), p.Release(), p.filenameArch())
}

func (p *Package) filenameArch() string {
	switch {
	case !p.IsSource():
		return p.Arch()
	case p.Header.Has(TagNoSource) || p.Header.Has(TagNoPatch):
		return "nosrc"
	default:
		return "src"
	}
}

// SafeFilename returns Filename, or an error if a component it is built
// from (name, version, release, architecture) is empty, starts with '.',
// or contains '/', '\\' or control characters, so the result is always a
// plain file name.
func (p *Package) SafeFilename() (string, error) {
	for _, c := range []struct{ what, v string }{
		{"name", p.Name()}, {"version", p.Version()}, {"release", p.Release()}, {"architecture", p.filenameArch()},
	} {
		if c.v == "" || strings.HasPrefix(c.v, ".") || strings.ContainsAny(c.v, "/\\") ||
			strings.ContainsFunc(c.v, isControl) {
			return "", fmt.Errorf("package %s %q is unsafe in a file name", c.what, c.v)
		}
	}
	return p.Filename(), nil
}

// SyncSelfProvides updates dependencies that described the package's
// original identity to match its current name and EVR: the "name" and
// "config(name)" provides, the "name(isa) = EVR" provide (isa being an rpm
// ISA marker such as "x86-64"; other "name(...)" provides are left alone), and the "config(name)" requires
// rpmbuild adds for packages with %config files. Versions are updated only
// where they were "= original EVR". It returns the number of entries changed.
func (p *Package) SyncSelfProvides() (int, error) {
	if p.origName == p.Name() && p.origEVR == p.EVR() {
		return 0, nil
	}
	total := 0
	for _, k := range []DepKind{Provides, Requires} {
		n, err := p.syncSelfDeps(k)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (p *Package) syncSelfDeps(kind DepKind) (int, error) {
	oldName, newName := p.origName, p.Name()
	oldEVR, newEVR := p.origEVR, p.EVR()
	oldVR := oldEVR
	if _, vr, ok := strings.Cut(oldEVR, ":"); ok {
		oldVR = vr
	}

	deps := p.Dependencies(kind)
	changed := 0
	for i, d := range deps {
		var name string
		switch {
		case d.Name == "config("+oldName+")":
			name = "config(" + newName + ")"
		case kind != Provides:
			continue
		case d.Name == oldName:
			name = newName
		case isISAProvide(oldName, d.Name) && d.Flags&SenseMask == SenseEqual && (d.Version == oldEVR || d.Version == oldVR):
			name = newName + d.Name[len(oldName):]
		default:
			continue
		}
		nd := d
		nd.Name = name
		if d.Flags&SenseMask == SenseEqual && (d.Version == oldEVR || d.Version == oldVR) {
			nd.Version = newEVR
		}
		if nd != d {
			deps[i] = nd
			changed++
		}
	}
	if changed == 0 {
		return 0, nil
	}
	return changed, p.SetDependencies(kind, deps)
}
