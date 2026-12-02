package remeta

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"
)

// ReadOptions controls how strictly ReadWithOptions checks a package. The
// zero value, which Read and OpenFile use, is the safe default: every
// relaxation is an explicit opt-in.
//
// The checks exist because Write recomputes the header digests, sizes and
// MD5 in the signature header: without them a corrupted or tampered package
// would come out of an edit with every digest valid again.
type ReadOptions struct {
	// AllowNoHeaderDigest accepts a package whose signature header carries
	// no SHA1, SHA256 or SHA3-256 digest of the main header, so the main
	// header's integrity cannot be checked before it is edited.
	AllowNoHeaderDigest bool
	// AllowNoRegion accepts legacy headers that have no region tag (no
	// immutable region) at all. Such headers come only from very old rpm
	// versions; rpm 6 rejects them.
	AllowNoRegion bool
	// SkipPayloadVerification skips checking the payload against the
	// signature header's SIZE, LONGSIZE and MD5 and the main header's
	// payload size and digests. Those checks read the whole payload. Skip
	// them only to inspect a package: Write recomputes SIZE, LONGSIZE and
	// MD5 over whatever payload is there, so writing an unverified package
	// can make a corrupt payload look intact to rpm versions that only check
	// those.
	SkipPayloadVerification bool
}

// ReadWithOptions is Read with explicit validation options.
func ReadWithOptions(r io.ReadSeeker, opts ReadOptions) (*Package, error) {
	return readPackage(r, opts)
}

// OpenFileWithOptions is OpenFile with explicit validation options.
func OpenFileWithOptions(path string, opts ReadOptions) (*Package, *os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	p, err := readPackage(f, opts)
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, f, nil
}

// verify runs the integrity and consistency checks Read applies before a
// package may be edited.
func (p *Package) verify(opts ReadOptions) error {
	if err := validateMainHeader(p.Header); err != nil {
		return fmt.Errorf("main header: %w", err)
	}
	if err := verifyHeaderDigests(p.Signature, p.origHeaderRaw, opts.AllowNoHeaderDigest); err != nil {
		return err
	}
	if opts.SkipPayloadVerification {
		return nil
	}
	return verifyPayload(p.src, p.payloadOffset, p.Signature, p.Header, p.origHeaderRaw)
}

// maxI18NLocales caps the number of locales in the I18N table, and so the
// number of values a translatable string may carry. Real packages have a
// handful at most.
const maxI18NLocales = 1024

// tagRule is the type (and, if single, count of 1) a well-known main header
// tag must have.
type tagRule struct {
	types  []TagType
	single bool
}

var (
	ruleString      = tagRule{types: []TagType{TypeString}, single: true}
	ruleI18N        = tagRule{types: []TagType{TypeI18NString, TypeString}}
	ruleStringArray = tagRule{types: []TagType{TypeStringArray}}
	ruleInt32       = tagRule{types: []TagType{TypeInt32}, single: true}
	ruleInt32Array  = tagRule{types: []TagType{TypeInt32}}
	// rpm 4 stores PAYLOADDIGEST as a STRING_ARRAY; rpm 6's newer payload
	// digests are plain STRINGs.
	ruleDigest = tagRule{types: []TagType{TypeStringArray, TypeString}}
)

// mainTagRules covers the main header tags this package reads or edits.
// Everything else is copied through untouched and is not type-checked.
var mainTagRules = func() map[Tag]tagRule {
	m := map[Tag]tagRule{
		TagHeaderI18NTable:   ruleStringArray,
		TagEpoch:             ruleInt32,
		TagBuildTime:         ruleInt32,
		TagArch:              ruleString,
		TagSourceNEVR:        ruleString,
		TagRPMFormat:         ruleInt32,
		tagPayloadDigest:     ruleDigest,
		tagPayloadDigestAlgo: ruleInt32,
		tagPayloadSHA512:     ruleDigest,
		tagPayloadSHA3_256:   ruleDigest,
		tagPayloadSize:       {types: []TagType{TypeInt32, TypeInt64}, single: true},
	}
	for _, f := range Fields {
		if f.Type == TypeI18NString {
			m[f.Tag] = ruleI18N
		} else {
			m[f.Tag] = ruleString
		}
	}
	for _, t := range depTagMap {
		m[t.name] = ruleStringArray
		m[t.version] = ruleStringArray
		m[t.flags] = ruleInt32Array
	}
	return m
}()

// validateMainHeader checks the types and counts of the tags this package
// interprets, so that a malformed value is refused instead of being
// silently misread (and then rewritten) by the accessors.
func validateMainHeader(h *Header) error {
	for _, tag := range h.Tags() {
		e := h.Get(tag)
		rule, ok := mainTagRules[tag]
		if !ok {
			continue
		}
		if !slices.Contains(rule.types, e.Type) {
			return fmt.Errorf("tag %d has type %d, want one of %v", tag, e.Type, rule.types)
		}
		if rule.single && e.Count != 1 {
			return fmt.Errorf("tag %d has %d values, want 1", tag, e.Count)
		}
	}
	if v := h.Get(TagRPMFormat).Ints(); len(v) > 0 && v[0] != 4 && v[0] != 6 {
		return fmt.Errorf("unsupported package format version %d", v[0])
	}

	// Translatable strings hold one value per I18N table locale, at most.
	locales := uint32(1)
	if t := h.Get(TagHeaderI18NTable); t != nil {
		if t.Count > maxI18NLocales {
			return fmt.Errorf("I18N table has %d locales (max %d)", t.Count, maxI18NLocales)
		}
		locales = t.Count
	}
	for _, tag := range h.Tags() {
		if e := h.Get(tag); e.Type == TypeI18NString && e.Count > locales {
			return fmt.Errorf("tag %d has %d translations for %d locales", tag, e.Count, locales)
		}
	}

	// Each dependency is spread over three parallel arrays; rpm refuses
	// them when their lengths differ.
	for _, k := range DepKinds {
		t := depTagMap[k]
		var n uint32
		if e := h.Get(t.name); e != nil {
			n = e.Count
		}
		for _, other := range []Tag{t.flags, t.version} {
			if e := h.Get(other); e != nil && e.Count != n {
				return fmt.Errorf("%s: tag %d has %d entries for %d names", k, other, e.Count, n)
			}
		}
	}
	return nil
}

// verifyHeaderDigests checks every header digest in the signature header
// against the main header as read.
func verifyHeaderDigests(sig *Header, hdr []byte, allowNone bool) error {
	found := 0
	for _, d := range []struct {
		tag  Tag
		name string
		sum  func([]byte) []byte
	}{
		{SigTagSHA1, "SHA1", func(b []byte) []byte { s := sha1.Sum(b); return s[:] }},
		{SigTagSHA256, "SHA256", func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }},
		{SigTagSHA3_256, "SHA3-256", func(b []byte) []byte { s := sha3.Sum256(b); return s[:] }},
	} {
		e := sig.Get(d.tag)
		if e == nil {
			continue
		}
		if e.Type != TypeString {
			return fmt.Errorf("header %s digest has type %d, want STRING", d.name, e.Type)
		}
		want, err := hex.DecodeString(sig.String(d.tag))
		if err != nil {
			return fmt.Errorf("header %s digest is malformed: %w", d.name, err)
		}
		if !bytes.Equal(want, d.sum(hdr)) {
			return fmt.Errorf("header %s digest mismatch: the main header is corrupt or was modified", d.name)
		}
		found++
	}
	if found == 0 && !allowNone {
		return errors.New("signature header has no SHA1, SHA256 or SHA3-256 header digest; the main header cannot be verified")
	}
	return nil
}

// OpenPGP hash algorithm IDs (RFC 4880 section 9.4, RFC 9580), which rpm
// uses for PAYLOADDIGESTALGO.
func payloadHash(algo int64) (hash.Hash, string) {
	switch algo {
	case 1:
		return md5.New(), "MD5"
	case 2:
		return sha1.New(), "SHA1"
	case 8:
		return sha256.New(), "SHA256"
	case 9:
		return sha512.New384(), "SHA384"
	case 10:
		return sha512.New(), "SHA512"
	case 11:
		return sha256.New224(), "SHA224"
	case 12:
		return sha3.New256(), "SHA3-256"
	case 14:
		return sha3.New512(), "SHA3-512"
	default:
		return nil, ""
	}
}

// verifyPayload checks the payload as stored (from payloadOffset to EOF)
// against every size and digest that describes it: SIZE, LONGSIZE and MD5
// in the signature header, PAYLOADSIZE and the payload digests in the main
// header. The payload is streamed, not buffered.
func verifyPayload(src io.ReadSeeker, payloadOffset int64, sig, hdr *Header, hdrRaw []byte) error {
	type check struct {
		name string
		h    hash.Hash
		want []byte
	}
	var checks []check
	addDigest := func(name string, h hash.Hash, e *Entry) error {
		want, err := hex.DecodeString(e.Strings()[0])
		if err != nil {
			return fmt.Errorf("payload %s digest is malformed: %w", name, err)
		}
		checks = append(checks, check{"payload " + name + " digest", h, want})
		return nil
	}
	if e := hdr.Get(tagPayloadDigest); e != nil {
		algo := int64(8) // rpm 6 drops the algorithm tag: always SHA256
		if v := hdr.Get(tagPayloadDigestAlgo).Ints(); len(v) > 0 {
			algo = v[0]
		}
		h, name := payloadHash(algo)
		if h == nil {
			return fmt.Errorf("unsupported payload digest algorithm %d", algo)
		}
		if err := addDigest(name, h, e); err != nil {
			return err
		}
	}
	if e := hdr.Get(tagPayloadSHA512); e != nil {
		if err := addDigest("SHA512", sha512.New(), e); err != nil {
			return err
		}
	}
	if e := hdr.Get(tagPayloadSHA3_256); e != nil {
		if err := addDigest("SHA3-256", sha3.New256(), e); err != nil {
			return err
		}
	}
	if e := sig.Get(SigTagMD5); e != nil {
		if e.Type != TypeBin || e.Count != md5.Size {
			return fmt.Errorf("signature MD5 has type %d and %d bytes, want BIN of %d", e.Type, e.Count, md5.Size)
		}
		h := md5.New()
		h.Write(hdrRaw)
		checks = append(checks, check{"header+payload MD5 digest", h, e.Data})
	}

	if _, err := src.Seek(payloadOffset, io.SeekStart); err != nil {
		return err
	}
	var size int64
	if len(checks) == 0 {
		end, err := src.Seek(0, io.SeekEnd)
		if err != nil {
			return err
		}
		size = end - payloadOffset
	} else {
		ws := make([]io.Writer, len(checks))
		for i, c := range checks {
			ws[i] = c.h
		}
		n, err := io.Copy(io.MultiWriter(ws...), src)
		if err != nil {
			return fmt.Errorf("reading payload: %w", err)
		}
		size = n
	}

	// Sizes first: a truncated file is better reported as such than as a
	// digest mismatch.
	total := int64(len(hdrRaw)) + size
	for _, s := range []struct {
		h    *Header
		tag  Tag
		name string
		typ  TagType
		want int64
	}{
		{sig, SigTagSize, "signature SIZE", TypeInt32, total},
		{sig, SigTagLongSize, "signature LONGSIZE", TypeInt64, total},
		{hdr, tagPayloadSize, "PAYLOADSIZE", 0, size},
	} {
		e := s.h.Get(s.tag)
		if e == nil {
			continue
		}
		if (s.typ != 0 && e.Type != s.typ) || e.Count != 1 {
			return fmt.Errorf("%s has type %d count %d", s.name, e.Type, e.Count)
		}
		if got := e.Ints()[0]; got != s.want {
			return fmt.Errorf("%s is %d but the package has %d bytes: truncated or corrupt", s.name, got, s.want)
		}
	}
	for _, c := range checks {
		if !bytes.Equal(c.h.Sum(nil), c.want) {
			return fmt.Errorf("%s mismatch: the payload is corrupt or was modified", c.name)
		}
	}
	return nil
}
