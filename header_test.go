package remeta

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

func parse(t *testing.T, b []byte, region Tag) *Header {
	t.Helper()
	h, n, err := readHeader(bytes.NewReader(b), region)
	must(t, err)
	if n != int64(len(b)) {
		t.Fatalf("consumed %d bytes, header is %d", n, len(b))
	}
	return h
}

func TestHeaderRoundTripAllTypes(t *testing.T) {
	h := newHeader(tagHeaderImmutable)
	h.entries[2000] = &Entry{Tag: 2000, Type: TypeChar, Count: 3, Data: []byte("abc")}
	h.entries[2001] = &Entry{Tag: 2001, Type: TypeInt8, Count: 1, Data: []byte{0xff}}
	h.entries[2002] = &Entry{Tag: 2002, Type: TypeInt16, Count: 2, Data: []byte{0, 1, 0xff, 0xfe}}
	h.SetInt32s(2003, 1, 0xffffffff)
	h.SetInt64s(2004, 1<<40)
	must(t, h.SetStrings(2005, TypeString, "hello"))
	h.SetBin(2006, []byte{0, 1, 2})
	must(t, h.SetStrings(2007, TypeStringArray, "a", "", "c"))
	must(t, h.SetStrings(2008, TypeI18NString, "C value", "de value"))

	b := h.Bytes()
	got := parse(t, b, tagHeaderImmutable)
	if !slices.Equal(got.Tags(), h.Tags()) {
		t.Fatalf("tags %v, want %v", got.Tags(), h.Tags())
	}
	for _, tag := range h.Tags() {
		w, g := h.Get(tag), got.Get(tag)
		if g.Type != w.Type || g.Count != w.Count || !bytes.Equal(g.Data, w.Data) {
			t.Errorf("tag %d: got %+v, want %+v", tag, g, w)
		}
	}
	// Serializing a parsed header reproduces it exactly.
	if !bytes.Equal(got.Bytes(), b) {
		t.Error("re-serialization differs")
	}

	if v := got.Get(2002).Ints(); !slices.Equal(v, []int64{1, 0xfffe}) {
		t.Errorf("INT16 = %v", v)
	}
	if v := got.Get(2003).Ints(); !slices.Equal(v, []int64{1, 0xffffffff}) {
		t.Errorf("INT32 = %v", v)
	}
	if v := got.Get(2004).Ints(); !slices.Equal(v, []int64{1 << 40}) {
		t.Errorf("INT64 = %v", v)
	}
	if v := got.Get(2007).Strings(); !slices.Equal(v, []string{"a", "", "c"}) {
		t.Errorf("STRING_ARRAY = %q", v)
	}
	if got.String(2008) != "C value" {
		t.Errorf("I18N first value = %q", got.String(2008))
	}
	if got.Get(2005).Ints() != nil || got.Get(2003).Strings() != nil {
		t.Error("type-mismatched decoders should return nil")
	}
	if got.Get(9999).Strings() != nil || got.Get(9999).Ints() != nil || got.String(9999) != "" {
		t.Error("missing tag should decode as empty")
	}
}

func TestHeaderLayout(t *testing.T) {
	h := newHeader(tagHeaderImmutable)
	must(t, h.SetStrings(1000, TypeString, "x")) // 2 bytes: misaligns what follows
	h.SetInt64s(1001, 7)
	h.SetInt32s(1002, 9)
	b := h.Bytes()

	if !bytes.Equal(b[:8], headerMagic) {
		t.Fatal("bad magic")
	}
	il := int(binary.BigEndian.Uint32(b[8:]))
	dl := int(binary.BigEndian.Uint32(b[12:]))
	if il != 4 || len(b) != 16+il*16+dl {
		t.Fatalf("il=%d dl=%d len=%d", il, dl, len(b))
	}
	index, data := b[16:16+il*16], b[16+il*16:]
	entry := func(i int) (Tag, TagType, int32, uint32) {
		e := index[i*16:]
		return Tag(binary.BigEndian.Uint32(e)), TagType(binary.BigEndian.Uint32(e[4:])),
			int32(binary.BigEndian.Uint32(e[8:])), binary.BigEndian.Uint32(e[12:])
	}

	// First index entry is the region tag pointing at the trailer, which is
	// the last 16 bytes of data and holds offset -(il*16).
	tag, typ, off, cnt := entry(0)
	if tag != tagHeaderImmutable || typ != TypeBin || cnt != 16 || int(off) != dl-16 {
		t.Fatalf("region entry = %d %d %d %d", tag, typ, off, cnt)
	}
	trailer := data[dl-16:]
	if Tag(binary.BigEndian.Uint32(trailer)) != tagHeaderImmutable ||
		int32(binary.BigEndian.Uint32(trailer[8:])) != int32(-il*16) {
		t.Errorf("bad region trailer %x", trailer)
	}

	// Entries are sorted by tag and naturally aligned.
	prev := Tag(0)
	for i := 1; i < il; i++ {
		tag, typ, off, _ := entry(i)
		if tag <= prev {
			t.Errorf("entry %d: tag %d not sorted", i, tag)
		}
		prev = tag
		if a := typ.size(); a > 1 && int(off)%a != 0 {
			t.Errorf("tag %d (type %d) at misaligned offset %d", tag, typ, off)
		}
	}
}

func TestHeaderSetters(t *testing.T) {
	h := newHeader(tagHeaderImmutable)
	if err := h.SetStrings(1, TypeString); err == nil {
		t.Error("STRING with no value accepted")
	}
	if err := h.SetStrings(1, TypeString, "a", "b"); err == nil {
		t.Error("STRING with two values accepted")
	}
	if err := h.SetStrings(1, TypeInt32, "a"); err == nil {
		t.Error("non-string type accepted")
	}
	if err := h.SetStrings(1, TypeString, "a\x00b"); err == nil {
		t.Error("NUL byte accepted")
	}

	// Setting an empty array deletes the tag.
	must(t, h.SetStrings(2, TypeStringArray, "x"))
	must(t, h.SetStrings(2, TypeStringArray))
	h.SetInt32s(3, 1)
	h.SetInt32s(3)
	h.SetInt64s(4, 1)
	h.SetInt64s(4)
	if len(h.Tags()) != 0 {
		t.Errorf("tags left: %v", h.Tags())
	}

	// SetBin copies its input.
	buf := []byte{1, 2, 3}
	h.SetBin(5, buf)
	buf[0] = 9
	if h.Get(5).Data[0] != 1 {
		t.Error("SetBin aliases caller's slice")
	}
	h.Delete(5)
	if h.Has(5) {
		t.Error("Delete did not remove tag")
	}
}

func TestReadHeaderRejectsMalformed(t *testing.T) {
	good := func() []byte {
		h := newHeader(tagHeaderImmutable)
		must(t, h.SetStrings(1000, TypeString, "name"))
		h.SetInt32s(1001, 5)
		return h.Bytes()
	}
	put := func(b []byte, off int, v uint32) []byte {
		binary.BigEndian.PutUint32(b[off:], v)
		return b
	}
	// Index entry i starts at 16+16*i; entry 1 is the STRING, entry 2 the INT32.
	for _, tc := range []struct {
		name string
		b    []byte
		want string
	}{
		{"empty", nil, "preamble"},
		{"short preamble", good()[:10], "preamble"},
		{"bad magic", append([]byte{0, 0, 0, 0}, good()[4:]...), "magic"},
		{"zero il", put(good(), 8, 0), "index length"},
		{"huge il", put(good(), 8, maxIndexEntries+1), "index length"},
		{"huge dl", put(good(), 12, maxDataLength+1), "data length"},
		{"truncated index", good()[:30], "index"},
		{"truncated data", good()[:len(good())-1], "data"},
		{"negative offset", put(good(), 16+16+8, 0xfffffff0), "out of range"},
		{"offset past end", put(good(), 16+16+8, 1000), "out of range"},
		{"zero count", put(good(), 16+32+12, 0), "count"},
		{"int array past end", put(good(), 16+32+12, 1000), "bounds"},
		{"string count 2", put(good(), 16+16+12, 2), "count != 1"},
		{"unknown type", put(good(), 16+32+4, 42), "unsupported"},
		{"bad region type", put(good(), 16+4, uint32(TypeInt32)), "region"},
		// Point the STRING at the INT32, made NUL-free: no NUL follows
		// before the region trailer, which entry data may not run into.
		{"unterminated string", func() []byte {
			b := good()
			put(b, 16+3*16+8, 0x01010101)
			return put(b, 16+16+8, 8)
		}(), "unterminated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readHeader(bytes.NewReader(tc.b), tagHeaderImmutable)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// FuzzReadHeader checks that arbitrary input never panics and that anything
// accepted survives a serialize/parse round trip.
func FuzzReadHeader(f *testing.F) {
	h := newHeader(tagHeaderImmutable)
	_ = h.SetStrings(1000, TypeString, "foo")
	_ = h.SetStrings(1049, TypeStringArray, "a", "b")
	h.SetInt32s(1048, 1, 2)
	h.SetBin(5000, []byte{1, 2, 3})
	f.Add(h.Bytes())
	for _, fx := range []string{"v4", "v6-rsa"} {
		if b, err := os.ReadFile(rpmtest.Testdata() + "/remeta-fixture-1.4.2-3.fx.x86_64." + fx + ".rpm"); err == nil {
			if p, err := Read(bytes.NewReader(b)); err == nil {
				f.Add(p.origHeaderRaw)
			}
		}
	}
	for _, tc := range malformedHeaders() {
		f.Add(tc.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		h, _, err := readHeader(bytes.NewReader(b), tagHeaderImmutable)
		if err != nil {
			return
		}
		for _, tag := range h.Tags() {
			h.Get(tag).Strings()
			h.Get(tag).Ints()
		}
		h2, _, err := readHeader(bytes.NewReader(h.Bytes()), tagHeaderImmutable)
		if err != nil {
			t.Fatalf("re-reading serialized header: %v", err)
		}
		if !bytes.Equal(h2.Bytes(), h.Bytes()) {
			t.Fatal("serialization not stable")
		}
	})
}
