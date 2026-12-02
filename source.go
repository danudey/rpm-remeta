package remeta

import "encoding/binary"

// Main header tags that mark source packages.
const (
	TagNoSource      Tag = 1051 // source files left out of a .nosrc.rpm
	TagNoPatch       Tag = 1052 // patch files left out of a .nosrc.rpm
	TagSourcePackage Tag = 1106 // set in source packages
)

// leadTypeSource is the lead's package type for source packages.
const leadTypeSource = 1

// IsSource reports whether the package is a source package. rpm decides
// this by the absence of the SOURCERPM tag; rpmbuild also sets the
// SOURCEPACKAGE tag and marks the lead, and any of the three counts here.
func (p *Package) IsSource() bool {
	if p.Header.Has(TagSourcePackage) || !p.Header.Has(TagSourceRPM) {
		return true
	}
	return len(p.lead) >= 8 && binary.BigEndian.Uint16(p.lead[6:8]) == leadTypeSource
}
