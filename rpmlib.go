package remeta

import "strings"

// rpmlibFeature is an rpmlib() requirement rpmbuild adds when a package
// uses a feature older rpm versions do not understand. The versions are
// the ones rpm itself records (lib/rpmlibprov.c).
type rpmlibFeature struct{ name, version string }

var (
	featureTilde = rpmlibFeature{"rpmlib(TildeInVersions)", "4.10.0-1"}
	featureCaret = rpmlibFeature{"rpmlib(CaretInVersions)", "4.15.0-1"}
	featureRich  = rpmlibFeature{"rpmlib(RichDependencies)", "4.12.0-1"}
)

// addRPMLibFeatures adds the rpmlib() requirements rpmbuild would have
// added for the package as it is now: TildeInVersions and CaretInVersions
// when its version, release or a versioned dependency uses '~' or '^', and
// RichDependencies when it has rich dependencies. Existing requirements are
// never removed.
func (p *Package) addRPMLibFeatures() error {
	need := map[rpmlibFeature]bool{}
	check := func(v string) {
		if strings.Contains(v, "~") {
			need[featureTilde] = true
		}
		if strings.Contains(v, "^") {
			need[featureCaret] = true
		}
	}
	check(p.Version())
	check(p.Release())
	for _, k := range DepKinds {
		for _, d := range p.Dependencies(k) {
			if d.Flags&SenseMask != 0 {
				check(d.Version)
			}
			if isRich(d.Name) {
				need[featureRich] = true
			}
		}
	}
	for _, f := range []rpmlibFeature{featureTilde, featureCaret, featureRich} {
		if !need[f] || p.hasDependency(Requires, f.name) {
			continue
		}
		if err := p.AddDependency(Requires, Dependency{
			Name: f.name, Flags: SenseRPMLib | SenseLess | SenseEqual, Version: f.version,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (p *Package) hasDependency(kind DepKind, name string) bool {
	for _, d := range p.Dependencies(kind) {
		if d.Name == name {
			return true
		}
	}
	return false
}
