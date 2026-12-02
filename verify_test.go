package remeta

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

// assemble builds a package around main header bytes hdr and payload with a
// signature header whose SHA256, SIZE and MD5 are all correct, so that only
// the check under test can fail. sigEdit, if set, adjusts the signature
// header first.
func assemble(t *testing.T, hdr, payload []byte, sigEdit func(sig *Header)) []byte {
	t.Helper()
	sig := newHeader(tagHeaderSignatures)
	sum := sha256.Sum256(hdr)
	must(t, sig.SetStrings(SigTagSHA256, TypeString, hex.EncodeToString(sum[:])))
	sig.SetInt32s(SigTagSize, uint32(len(hdr)+len(payload)))
	m := md5.Sum(append(slices.Clone(hdr), payload...))
	sig.SetBin(SigTagMD5, m[:])
	if sigEdit != nil {
		sigEdit(sig)
	}
	sb := sig.Bytes()
	lead := make([]byte, leadSize)
	copy(lead, leadMagic)
	lead[4] = 3
	lead[79] = 5
	out := slices.Concat(lead, sb, make([]byte, padding(int64(len(sb)))), hdr, payload)
	return out
}

// baseHeader returns the main header of buildRPM's package.
func baseHeader(t *testing.T) *Header {
	t.Helper()
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	return &Header{regionTag: tagHeaderImmutable, entries: cloneEntries(p.Header.entries)}
}

func wantReadErr(t *testing.T, b []byte, want string) {
	t.Helper()
	_, err := Read(bytes.NewReader(b))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want containing %q", err, want)
	}
}

// fixtureParts splits a fixture into its parsed package, main header bytes
// and payload.
func fixtureParts(t *testing.T, fx rpmtest.Fixture) (*Package, []byte, []byte) {
	t.Helper()
	p, in := openFixture(t, fx)
	return p, p.origHeaderRaw, in[p.payloadOffset:]
}

func TestAllFixturesRead(t *testing.T) {
	paths := []string{rpmtest.Testdata() + "/tiny-1.0-1.noarch.rpm"}
	for _, fx := range rpmtest.Fixtures(t) {
		paths = append(paths, fx.Path)
	}
	for _, path := range paths {
		p, f, err := OpenFile(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		f.Close()
		if p.Name() == "" {
			t.Errorf("%s: no name", path)
		}
	}
}

// Issue 1: a corrupted main header used to come out of an edit with fresh,
// valid digests.
func TestReadVerifiesHeaderDigests(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			p, in := openFixture(t, fx)
			hdrStart := p.payloadOffset - int64(len(p.origHeaderRaw))
			i := bytes.Index(p.origHeaderRaw, []byte("MIT\x00"))
			if i < 0 {
				t.Fatal("license not found")
			}
			bad := slices.Clone(in)
			bad[hdrStart+int64(i)] ^= 1 // "MIT" -> "LIT"
			wantReadErr(t, bad, "digest mismatch")
			if _, err := ReadWithOptions(bytes.NewReader(bad), ReadOptions{AllowNoHeaderDigest: true, SkipPayloadVerification: true}); err == nil {
				t.Error("options must not disable checking digests that are present")
			}
		})
	}

	hdr := baseHeader(t).Bytes()
	payload := testPayload
	for _, tc := range []struct {
		name string
		edit func(*Header)
		want string
	}{
		{"no digest", func(s *Header) { s.Delete(SigTagSHA256) }, "no SHA1, SHA256 or SHA3-256"},
		{"wrong SHA1", func(s *Header) { must(t, s.SetStrings(SigTagSHA1, TypeString, strings.Repeat("00", 20))) }, "SHA1 digest mismatch"},
		{"wrong SHA3", func(s *Header) { must(t, s.SetStrings(SigTagSHA3_256, TypeString, strings.Repeat("00", 32))) }, "SHA3-256 digest mismatch"},
		{"not hex", func(s *Header) { must(t, s.SetStrings(SigTagSHA256, TypeString, "zz")) }, "malformed"},
		{"wrong type", func(s *Header) { s.SetBin(SigTagSHA256, []byte("x")) }, "want STRING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantReadErr(t, assemble(t, hdr, payload, tc.edit), tc.want)
		})
	}
	// Packages without any header digest only with the explicit option.
	b := assemble(t, hdr, payload, func(s *Header) { s.Delete(SigTagSHA256) })
	if _, err := ReadWithOptions(bytes.NewReader(b), ReadOptions{AllowNoHeaderDigest: true}); err != nil {
		t.Errorf("AllowNoHeaderDigest: %v", err)
	}
}

// Issue 7: sizes, MD5 and payload digests are checked against the payload.
func TestReadVerifiesPayload(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			_, in := openFixture(t, fx)
			want := "PAYLOADSIZE"
			if fx.Format == 4 {
				want = "signature SIZE"
			}
			wantReadErr(t, in[:len(in)-1], want)
			wantReadErr(t, append(slices.Clone(in), 0), want)
			bad := slices.Clone(in)
			bad[len(bad)-10] ^= 1
			wantReadErr(t, bad, "payload SHA256 digest mismatch")

			// Inspection without payload checks is possible on request.
			if _, err := ReadWithOptions(bytes.NewReader(bad), ReadOptions{SkipPayloadVerification: true}); err != nil {
				t.Errorf("SkipPayloadVerification: %v", err)
			}
		})
	}

	// An old-style package whose payload is covered only by SIZE and MD5:
	// rewriting it used to launder a corrupt payload into a valid MD5.
	h := baseHeader(t)
	h.Delete(tagPayloadDigest)
	h.Delete(tagPayloadDigestAlgo)
	hdr := h.Bytes()
	good := assemble(t, hdr, testPayload, nil)
	if _, err := Read(bytes.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(good)
	bad[len(bad)-1] ^= 1
	wantReadErr(t, bad, "header+payload MD5 digest mismatch")

	for _, tc := range []struct {
		name string
		edit func(*Header)
		want string
	}{
		{"wrong SIZE", func(s *Header) { s.SetInt32s(SigTagSize, 1) }, "signature SIZE is 1"},
		{"wrong LONGSIZE", func(s *Header) { s.SetInt64s(SigTagLongSize, 1) }, "signature LONGSIZE is 1"},
		{"SIZE as INT64", func(s *Header) { s.SetInt64s(SigTagSize, uint64(len(hdr)+len(testPayload))) }, "SIZE has type 5"},
		{"short MD5", func(s *Header) { s.SetBin(SigTagMD5, []byte{1}) }, "MD5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantReadErr(t, assemble(t, hdr, testPayload, tc.edit), tc.want)
		})
	}
	// A correct LONGSIZE is fine.
	b := assemble(t, hdr, testPayload, func(s *Header) {
		s.Delete(SigTagSize)
		s.SetInt64s(SigTagLongSize, uint64(len(hdr)+len(testPayload)))
	})
	if _, err := Read(bytes.NewReader(b)); err != nil {
		t.Errorf("LONGSIZE: %v", err)
	}

	// Payload digests in the main header, for each algorithm.
	for _, tc := range []struct {
		name string
		edit func(*Header)
		want string
	}{
		{"SHA512 digest", func(h *Header) { must(t, h.SetStrings(tagPayloadSHA512, TypeString, strings.Repeat("00", 64))) }, "payload SHA512 digest mismatch"},
		{"SHA3 digest", func(h *Header) { must(t, h.SetStrings(tagPayloadSHA3_256, TypeString, strings.Repeat("00", 32))) }, "payload SHA3-256 digest mismatch"},
		{"algo SHA1", func(h *Header) { h.SetInt32s(tagPayloadDigestAlgo, 2) }, "payload SHA1 digest mismatch"},
		{"unknown algo", func(h *Header) { h.SetInt32s(tagPayloadDigestAlgo, 99) }, "unsupported payload digest algorithm 99"},
		{"PAYLOADSIZE", func(h *Header) { h.SetInt64s(tagPayloadSize, 5) }, "PAYLOADSIZE is 5"},
		{"not hex", func(h *Header) { must(t, h.SetStrings(tagPayloadDigest, TypeStringArray, "nothex")) }, "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := baseHeader(t)
			tc.edit(h)
			wantReadErr(t, assemble(t, h.Bytes(), testPayload, nil), tc.want)
		})
	}
}

// Issue 3: an entry injected outside the immutable region of a real
// package, with every digest recomputed so that only the region check can
// catch it. rpm refuses such a package ("tag number mismatch").
func TestReadRejectsDribble(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			_, hdr, payload := fixtureParts(t, fx)
			il := binary.BigEndian.Uint32(hdr[8:])
			dl := binary.BigEndian.Uint32(hdr[12:])
			index := hdr[16 : 16+il*16]
			data := hdr[16+il*16:]
			extra := make([]byte, entrySize)
			putEntry(extra, TagDistURL, TypeString, int32(dl), 1)
			value := []byte("DRIBBLE-INJECTED\x00")
			var b []byte
			b = append(b, headerMagic...)
			b = binary.BigEndian.AppendUint32(b, il+1)
			b = binary.BigEndian.AppendUint32(b, dl+uint32(len(value)))
			b = slices.Concat(b, index, extra, data, value)
			wantReadErr(t, assemble(t, b, payload, nil), "region")
		})
	}
}

// Issues 6 and 8: well-known tags must have the expected type and count.
func TestReadValidatesTagTypes(t *testing.T) {
	strs := func(tag Tag, typ TagType, v ...string) func(*Header) {
		return func(h *Header) { must(t, h.SetStrings(tag, typ, v...)) }
	}
	for _, tc := range []struct {
		name string
		edit func(*Header)
		want string
	}{
		{"name array", strs(TagName, TypeStringArray, "a", "b"), "tag 1000 has type 8"},
		{"release i18n", strs(TagRelease, TypeI18NString, "1"), "tag 1002 has type 9"},
		{"epoch string", strs(TagEpoch, TypeString, "1"), "tag 1003 has type 6"},
		{"epoch two values", func(h *Header) { h.SetInt32s(TagEpoch, 1, 2) }, "tag 1003 has 2 values"},
		{"format string", strs(TagRPMFormat, TypeString, "6"), "tag 5114 has type 6"},
		{"format 5", func(h *Header) { h.SetInt32s(TagRPMFormat, 5) }, "format version 5"},
		{"vendor array", strs(TagVendor, TypeStringArray, "x"), "tag 1011 has type 8"},
		{"summary array", strs(TagSummary, TypeStringArray, "a", "b", "c"), "tag 1004 has type 8"},
		{"summary binary", func(h *Header) { h.SetBin(TagSummary, []byte("x")) }, "tag 1004 has type 7"},
		{"too many translations", strs(TagSummary, TypeI18NString, "a", "b"), "2 translations for 1 locales"},
		{"translations without table", func(h *Header) {
			h.Delete(TagHeaderI18NTable)
			must(t, h.SetStrings(TagDescription, TypeI18NString, "a", "b"))
		}, "2 translations for 1 locales"},
		{"huge i18n table", func(h *Header) {
			must(t, h.SetStrings(TagHeaderI18NTable, TypeStringArray, make([]string, maxI18NLocales+1)...))
		}, "I18N table has 1025 locales"},
		{"requires flags short", func(h *Header) { h.SetInt32s(TagRequireFlags, 0) }, "requires: tag 1048 has 1 entries for 3 names"},
		{"provides versions long", strs(TagProvideVersion, TypeStringArray, "1", "2", "3", "4", "5"), "provides: tag 1113 has 5 entries for 4 names"},
		{"orphan conflict flags", func(h *Header) { h.SetInt32s(TagConflictFlags, 8) }, "conflicts: tag 1053 has 1 entries for 0 names"},
		{"flags as int16", func(h *Header) {
			h.entries[TagRequireFlags] = &Entry{Tag: TagRequireFlags, Type: TypeInt16, Count: 3, Data: make([]byte, 6)}
		}, "tag 1048 has type 3"},
		{"payload digest algo array", func(h *Header) { h.SetInt32s(tagPayloadDigestAlgo, 8, 8) }, "tag 5093 has 2 values"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := baseHeader(t)
			tc.edit(h)
			wantReadErr(t, assemble(t, h.Bytes(), testPayload, nil), tc.want)
		})
	}

	// Summary as a plain STRING is tolerated (rpm accepts any string type
	// for it), and Set turns it into a proper I18NSTRING.
	h := baseHeader(t)
	must(t, h.SetStrings(TagSummary, TypeString, "plain"))
	p, err := Read(bytes.NewReader(assemble(t, h.Bytes(), testPayload, nil)))
	must(t, err)
	must(t, p.Set(FieldSummary, "new"))
	if e := p.Header.Get(TagSummary); e.Type != TypeI18NString || e.Count != 1 {
		t.Errorf("summary = %+v", e)
	}
}

// Issue 6: Set on a translatable field takes its count from the I18N table,
// not from whatever the existing entry claims.
func TestSetI18NCount(t *testing.T) {
	p, err := Read(bytes.NewReader(buildRPM(t, false, nil)))
	must(t, err)
	// A huge STRING_ARRAY put in place directly (Read refuses one).
	p.Header.entries[TagSummary] = &Entry{Tag: TagSummary, Type: TypeStringArray, Count: 1 << 24, Data: make([]byte, 1<<24)}
	must(t, p.Set(FieldSummary, "x"))
	if e := p.Header.Get(TagSummary); e.Type != TypeI18NString || e.Count != 1 {
		t.Errorf("summary type %d count %d, want I18NSTRING of 1", e.Type, e.Count)
	}

	// Several locales: every one gets the value; a shorter entry keeps its
	// length (missing translations fall back to the first).
	must(t, p.Header.SetStrings(TagHeaderI18NTable, TypeStringArray, "C", "de", "fr"))
	must(t, p.Set(FieldDescription, "d"))
	if got := p.Header.Get(TagDescription).Strings(); !slices.Equal(got, []string{"d"}) {
		t.Errorf("description = %q", got)
	}
	p.Header.Delete(TagDescription)
	must(t, p.Set(FieldDescription, "d"))
	if got := p.Header.Get(TagDescription).Strings(); !slices.Equal(got, []string{"d", "d", "d"}) {
		t.Errorf("description = %q", got)
	}

	must(t, p.Header.SetStrings(TagHeaderI18NTable, TypeStringArray, make([]string, maxI18NLocales+1)...))
	if err := p.Set(FieldGroup, "g"); err == nil || !strings.Contains(err.Error(), "locales") {
		t.Errorf("huge I18N table: %v", err)
	}
}

// Issue 10: the lead.
func TestReadValidatesLead(t *testing.T) {
	good := buildRPM(t, false, nil)
	for _, tc := range []struct {
		name string
		off  int
		v    byte
		want string
	}{
		{"major 200", 4, 200, "lead version 200"},
		{"major 2", 4, 2, "lead version 2"},
		{"major 5", 4, 5, "lead version 5"},
		{"type 255", 7, 0xff, "lead type 255"},
		{"type high byte", 6, 1, "lead type 256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := slices.Clone(good)
			b[tc.off] = tc.v
			wantReadErr(t, b, tc.want)
		})
	}
	for _, ok := range []struct{ major, typ byte }{{3, 0}, {4, 0}, {3, 1}} {
		b := slices.Clone(good)
		b[4], b[7] = ok.major, ok.typ
		if _, err := Read(bytes.NewReader(b)); err != nil {
			t.Errorf("major %d type %d: %v", ok.major, ok.typ, err)
		}
	}
}

// The header-level crafted inputs are refused through Read too, even with
// valid digests, and a legacy region-less main header is accepted only with
// AllowNoRegion.
func TestReadMalformedHeaders(t *testing.T) {
	for _, tc := range malformedHeaders() {
		if tc.region != tagHeaderImmutable {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			wantReadErr(t, assemble(t, tc.b, testPayload, nil), "main header")
		})
	}

	h := baseHeader(t)
	var index, data []byte
	for _, tag := range h.Tags() {
		e := h.Get(tag)
		for a := e.Type.size(); a > 1 && len(data)%a != 0; {
			data = append(data, 0)
		}
		ent := make([]byte, entrySize)
		putEntry(ent, tag, e.Type, int32(len(data)), e.Count)
		index = append(index, ent...)
		data = append(data, e.Data...)
	}
	var legacy []byte
	legacy = append(legacy, headerMagic...)
	legacy = binary.BigEndian.AppendUint32(legacy, uint32(len(h.Tags())))
	legacy = binary.BigEndian.AppendUint32(legacy, uint32(len(data)))
	legacy = slices.Concat(legacy, index, data)
	b := assemble(t, legacy, testPayload, nil)
	wantReadErr(t, b, "missing region tag 63")
	p, err := ReadWithOptions(bytes.NewReader(b), ReadOptions{AllowNoRegion: true})
	must(t, err)
	if p.Name() != "foo" {
		t.Errorf("legacy name %q", p.Name())
	}
}
