package remeta

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// rawEntry is an index entry written verbatim, however wrong.
type rawEntry struct {
	tag Tag
	typ TagType
	off int32
	cnt uint32
}

// rawHeader assembles a header structure from an index and data area
// exactly as given.
func rawHeader(index []rawEntry, data []byte) []byte {
	out := slices.Clone(headerMagic)
	out = binary.BigEndian.AppendUint32(out, uint32(len(index)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	for _, e := range index {
		b := make([]byte, entrySize)
		putEntry(b, e.tag, e.typ, e.off, e.cnt)
		out = append(out, b...)
	}
	return append(out, data...)
}

// regioned builds a header whose index starts with a region tag pointing at
// a trailer appended to data; trailerOff is the trailer's (negative) offset.
// With trailerOff 0 the trailer covers every entry, as rpm requires.
func regioned(region Tag, entries []rawEntry, data []byte, trailerOff int32) []byte {
	il := len(entries) + 1
	if trailerOff == 0 {
		trailerOff = int32(-il * entrySize)
	}
	tr := make([]byte, entrySize)
	putEntry(tr, region, TypeBin, trailerOff, regionCount)
	index := append([]rawEntry{{region, TypeBin, int32(len(data)), regionCount}}, entries...)
	return rawHeader(index, append(slices.Clone(data), tr...))
}

type malformedHeader struct {
	name   string
	region Tag // the region the header is read as
	b      []byte
	want   string
}

// malformedHeaders are crafted headers readHeader must refuse. Each was
// accepted before input validation was added.
func malformedHeaders() []malformedHeader {
	str := []byte("hello\x00")
	one := []rawEntry{{1000, TypeString, 0, 1}}
	mh := func(name string, b []byte, want string) malformedHeader {
		return malformedHeader{name, tagHeaderImmutable, b, want}
	}

	// Memory exhaustion: many entries sharing the same bytes. Each used to
	// get its own copy, so a small header could allocate gigabytes.
	shared := make([]rawEntry, 2000)
	for i := range shared {
		shared[i] = rawEntry{Tag(5000 + i), TypeBin, 0, 1 << 10}
	}
	sharedData := make([]byte, 1<<10)

	// An entry injected outside the region (a "dribble"): the region
	// trailer still covers only the original entries.
	dribble := func() []byte {
		data := append(slices.Clone(str), make([]byte, entrySize)...) // room for the trailer
		putEntry(data[len(str):], tagHeaderImmutable, TypeBin, -2*entrySize, regionCount)
		data = append(data, "DRIBBLE-INJECTED\x00"...)
		return rawHeader([]rawEntry{
			{tagHeaderImmutable, TypeBin, int32(len(str)), regionCount},
			{1000, TypeString, 0, 1},
			{TagDistURL, TypeString, int32(len(str) + entrySize), 1},
		}, data)
	}()

	return []malformedHeader{
		mh("shared data", regioned(tagHeaderImmutable, shared, sharedData, 0), "overlaps"),
		mh("overlap", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeString, 0, 1}, {1001, TypeString, 2, 1}}, str, 0), "overlaps"),
		mh("offsets backwards", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeString, 6, 1}, {1001, TypeString, 0, 1}}, append(slices.Clone(str), "x\x00"...), 0), "overlaps"),
		mh("no region", rawHeader(one, str), "missing region"),
		mh("signature region in main header", regioned(tagHeaderSignatures, one, str, 0), "missing region tag 63"),
		mh("image region in main header", regioned(tagHeaderImage, one, str, 0), "missing region tag 63"),
		mh("region offset negative", rawHeader([]rawEntry{{tagHeaderImmutable, TypeBin, -5, regionCount}, {1000, TypeString, 0, 1}}, str), "trailer offset"),
		mh("region offset not at end", func() []byte {
			b := regioned(tagHeaderImmutable, one, append(slices.Clone(str), make([]byte, 16)...), 0)
			binary.BigEndian.PutUint32(b[16+8:], 0)
			return b
		}(), "trailer offset"),
		mh("trailer wrong tag", func() []byte {
			b := regioned(tagHeaderImmutable, one, str, 0)
			binary.BigEndian.PutUint32(b[len(b)-16:], uint32(tagHeaderSignatures))
			return b
		}(), "trailer"),
		mh("trailer wrong type", func() []byte {
			b := regioned(tagHeaderImmutable, one, str, 0)
			binary.BigEndian.PutUint32(b[len(b)-12:], uint32(TypeInt32))
			return b
		}(), "trailer"),
		mh("trailer covers too little", regioned(tagHeaderImmutable, one, str, -entrySize), "region must cover"),
		mh("trailer covers too much", regioned(tagHeaderImmutable, one, str, -3*entrySize), "region must cover"),
		mh("dribble", dribble, "region"),
		mh("second region tag", regioned(tagHeaderImmutable, []rawEntry{{tagHeaderImmutable, TypeBin, 0, regionCount}}, make([]byte, 16), 0), "region tag 63 at index 1"),
		mh("image tag inside", regioned(tagHeaderImmutable, []rawEntry{{tagHeaderImage, TypeBin, 0, regionCount}}, make([]byte, 16), 0), "region tag 61 at index 1"),
		mh("reserved tag", regioned(tagHeaderImmutable, []rawEntry{{99, TypeString, 0, 1}}, str, 0), "reserved tag 99"),
		mh("duplicate tag", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeString, 0, 1}, {1000, TypeString, 6, 1}}, append(slices.Clone(str), "x\x00"...), 0), "duplicate tag 1000"),
		mh("unsorted", regioned(tagHeaderImmutable, []rawEntry{{1001, TypeString, 0, 1}, {1000, TypeString, 6, 1}}, append(slices.Clone(str), "x\x00"...), 0), "not sorted"),
		mh("misaligned int32", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeInt32, 1, 1}}, make([]byte, 8), 0), "misaligned"),
		mh("misaligned int16", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeInt16, 3, 1}}, make([]byte, 8), 0), "misaligned"),
		mh("misaligned int64", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeInt64, 4, 1}}, make([]byte, 16), 0), "misaligned"),
		// BIN data that runs into the region trailer.
		mh("data into trailer", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeBin, 0, 8}}, make([]byte, 4), 0), "bounds"),
		mh("offset in trailer", regioned(tagHeaderImmutable, []rawEntry{{1000, TypeBin, 6, 1}}, make([]byte, 4), 0), "out of range"),
		{"main region in signature header", tagHeaderSignatures, regioned(tagHeaderImmutable, []rawEntry{{1000, TypeInt32, 0, 1}}, make([]byte, 4), 0), "missing region tag 62"},
		{"no region in signature header", tagHeaderSignatures, rawHeader([]rawEntry{{1000, TypeInt32, 0, 1}}, make([]byte, 4)), "missing region"},
	}
}

func TestReadHeaderValidation(t *testing.T) {
	for _, tc := range malformedHeaders() {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readHeader(bytes.NewReader(tc.b), tc.region)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestReadHeaderAccepts(t *testing.T) {
	str := []byte("hello\x00")
	// rpm tolerates HEADERIMAGE in the signature region trailer of some old
	// packages.
	b := regioned(tagHeaderSignatures, []rawEntry{{SigTagSize, TypeInt32, 0, 1}}, make([]byte, 4), 0)
	binary.BigEndian.PutUint32(b[len(b)-16:], uint32(tagHeaderImage))
	h := parse(t, b, tagHeaderSignatures)
	if !h.Has(SigTagSize) {
		t.Error("SIZE lost")
	}

	// Entries may be adjacent (offset == previous end) and padded.
	b = regioned(tagHeaderImmutable, []rawEntry{
		{1000, TypeString, 0, 1},
		{1001, TypeString, 6, 1},
		{1002, TypeInt32, 12, 1},
	}, append(append(slices.Clone(str), "world\x00"...), 0, 0, 0, 7), 0)
	h = parse(t, b, tagHeaderImmutable)
	if h.String(1001) != "world" || h.Get(1002).Ints()[0] != 7 {
		t.Errorf("parsed %q %v", h.String(1001), h.Get(1002).Ints())
	}

	// A legacy region-less header only with the explicit option.
	b = rawHeader([]rawEntry{{1000, TypeString, 0, 1}}, str)
	if _, _, err := readHeader(bytes.NewReader(b), tagHeaderImmutable); err == nil {
		t.Error("region-less header accepted by default")
	}
	h, _, err := readHeaderOpts(bytes.NewReader(b), tagHeaderImmutable, true)
	must(t, err)
	if h.String(1000) != "hello" {
		t.Errorf("legacy header: %q", h.String(1000))
	}
	// ...but even then a misplaced region tag is refused.
	b = rawHeader([]rawEntry{{tagHeaderSignatures, TypeBin, 0, regionCount}}, make([]byte, 16))
	if _, _, err := readHeaderOpts(bytes.NewReader(b), tagHeaderImmutable, true); err == nil {
		t.Error("wrong region tag accepted as legacy header")
	}
}

// Entry decoders never trust Count beyond what Data holds.
func TestEntryDecodersBoundCount(t *testing.T) {
	e := &Entry{Tag: 2000, Type: TypeInt8, Count: 1 << 30, Data: []byte{7}}
	if v := e.Ints(); len(v) != 1 || v[0] != 7 {
		t.Errorf("INT8 Ints = %v", v)
	}
	e = &Entry{Tag: 2000, Type: TypeInt64, Count: 3, Data: make([]byte, 12)}
	if v := e.Ints(); len(v) != 1 {
		t.Errorf("INT64 Ints = %v", v)
	}
	e = &Entry{Tag: 2000, Type: TypeStringArray, Count: 1 << 30, Data: []byte("a\x00b\x00")}
	if v := e.Strings(); len(v) != 3 || v[0] != "a" || v[1] != "b" {
		t.Errorf("Strings = %q", v)
	}
}
