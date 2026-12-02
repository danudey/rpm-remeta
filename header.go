package remeta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// headerMagic is the 8-byte preamble of every RPM header structure
// (3-byte magic, version 1, 4 reserved bytes).
var headerMagic = []byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0}

const (
	entrySize   = 16
	regionCount = 16 // size of a region trailer, also the count of the region tag

	// Sanity limits, mirroring rpm's own (lib/header_internal.h).
	maxIndexEntries = 0x0000ffff
	maxDataLength   = 0x0fffffff
)

// Entry is a single tag stored in an RPM header. Data holds the raw,
// big-endian encoded value exactly as it appears in the header data store.
type Entry struct {
	Tag   Tag
	Type  TagType
	Count uint32
	Data  []byte
}

// Header is a parsed RPM header (either the signature header or the main
// header). Entries are kept in a map keyed by tag; the region tag is not
// stored and is regenerated on serialization.
type Header struct {
	regionTag Tag
	entries   map[Tag]*Entry
}

func newHeader(region Tag) *Header {
	return &Header{regionTag: region, entries: map[Tag]*Entry{}}
}

// readHeader parses a header structure from r. regionTag is the region tag
// expected for this header (HEADERSIGNATURES or HEADERIMMUTABLE). It returns
// the header and the number of bytes consumed.
func readHeader(r io.Reader, regionTag Tag) (*Header, int64, error) {
	return readHeaderOpts(r, regionTag, false)
}

// readHeaderOpts is readHeader; allowNoRegion also accepts a legacy header
// that has no region tag at all.
func readHeaderOpts(r io.Reader, regionTag Tag, allowNoRegion bool) (*Header, int64, error) {
	pre := make([]byte, 16)
	if _, err := io.ReadFull(r, pre); err != nil {
		return nil, 0, fmt.Errorf("reading header preamble: %w", err)
	}
	if !bytes.Equal(pre[:8], headerMagic) {
		return nil, 0, errors.New("bad header magic")
	}
	il := binary.BigEndian.Uint32(pre[8:12])
	dl := binary.BigEndian.Uint32(pre[12:16])
	if il == 0 || il > maxIndexEntries {
		return nil, 0, fmt.Errorf("invalid header index length %d", il)
	}
	if dl > maxDataLength {
		return nil, 0, fmt.Errorf("invalid header data length %d", dl)
	}
	// Read through a LimitReader rather than allocating the claimed sizes up
	// front, so a corrupt length field cannot force a huge allocation.
	index, err := readN(r, int64(il)*entrySize)
	if err != nil {
		return nil, 0, fmt.Errorf("reading header index: %w", err)
	}
	data, err := readN(r, int64(dl))
	if err != nil {
		return nil, 0, fmt.Errorf("reading header data: %w", err)
	}

	h := newHeader(regionTag)
	first, dataEnd, err := checkRegion(index, data, il, regionTag, allowNoRegion)
	if err != nil {
		return nil, 0, err
	}
	// Mirror rpm's hdrblobVerifyInfo: every entry's data must start at or
	// after the end of the previous one (so entries cannot share bytes and
	// the decoded total is bounded by dl), be naturally aligned, and end
	// before the region trailer. Tags must be strictly ascending, which also
	// rules out duplicates.
	var end int64
	var prev Tag
	for i := first; i < il; i++ {
		e := index[i*entrySize : (i+1)*entrySize]
		tag := Tag(binary.BigEndian.Uint32(e[0:4]))
		typ := TagType(binary.BigEndian.Uint32(e[4:8]))
		off := int32(binary.BigEndian.Uint32(e[8:12]))
		cnt := binary.BigEndian.Uint32(e[12:16])

		switch {
		case isRegionTag(tag):
			return nil, 0, fmt.Errorf("region tag %d at index %d", tag, i)
		case tag < TagHeaderI18NTable:
			return nil, 0, fmt.Errorf("reserved tag %d at index %d", tag, i)
		case i > first && tag == prev:
			return nil, 0, fmt.Errorf("duplicate tag %d", tag)
		case i > first && tag < prev:
			return nil, 0, fmt.Errorf("index not sorted: tag %d after %d", tag, prev)
		}
		prev = tag
		if off < 0 || int64(off) > dataEnd {
			return nil, 0, fmt.Errorf("tag %d: data offset %d out of range", tag, off)
		}
		if int64(off) < end {
			return nil, 0, fmt.Errorf("tag %d: data at offset %d overlaps the previous entry", tag, off)
		}
		if a := typ.size(); a > 1 && int(off)%a != 0 {
			return nil, 0, fmt.Errorf("tag %d: type %d data at misaligned offset %d", tag, typ, off)
		}
		n, err := dataLength(typ, cnt, data[off:dataEnd])
		if err != nil {
			return nil, 0, fmt.Errorf("tag %d: %w", tag, err)
		}
		end = int64(off) + int64(n)
		buf := make([]byte, n)
		copy(buf, data[off:end])
		h.entries[tag] = &Entry{Tag: tag, Type: typ, Count: cnt, Data: buf}
	}
	return h, int64(16 + len(index) + len(data)), nil
}

// checkRegion validates the region tag that must open the index, and its
// trailer, the way rpm does for package files (hdrblobVerifyRegion with
// exact_size): index 0 is regionTag (BIN, count 16) pointing at the last 16
// bytes of the data area, and the trailer there repeats the tag with offset
// -(il*16), i.e. the region covers the whole header. It returns the index of
// the first ordinary entry and the end of the area entry data may occupy.
//
// A header whose first entry is not a region tag at all is a legacy
// region-less header; it is accepted only when allowNoRegion is set.
func checkRegion(index, data []byte, il uint32, regionTag Tag, allowNoRegion bool) (uint32, int64, error) {
	dl := int64(len(data))
	tag := Tag(binary.BigEndian.Uint32(index[0:4]))
	typ := TagType(binary.BigEndian.Uint32(index[4:8]))
	off := int64(int32(binary.BigEndian.Uint32(index[8:12])))
	cnt := binary.BigEndian.Uint32(index[12:16])

	if tag != regionTag {
		if !isRegionTag(tag) && allowNoRegion {
			return 0, dl, nil
		}
		return 0, 0, fmt.Errorf("missing region tag %d: index starts with tag %d", regionTag, tag)
	}
	if typ != TypeBin || cnt != regionCount {
		return 0, 0, fmt.Errorf("malformed region tag %d: type %d count %d", tag, typ, cnt)
	}
	if dl < regionCount || off != dl-regionCount {
		return 0, 0, fmt.Errorf("region tag %d: trailer offset %d, want %d", tag, off, dl-regionCount)
	}
	tr := data[off:]
	ttag := Tag(binary.BigEndian.Uint32(tr[0:4]))
	ttyp := TagType(binary.BigEndian.Uint32(tr[4:8]))
	toff := int64(int32(binary.BigEndian.Uint32(tr[8:12])))
	tcnt := binary.BigEndian.Uint32(tr[12:16])
	// rpm tolerates HEADERIMAGE in the signature region trailer of some
	// old packages.
	if regionTag == tagHeaderSignatures && ttag == tagHeaderImage {
		ttag = tagHeaderSignatures
	}
	if ttag != regionTag || ttyp != TypeBin || tcnt != regionCount {
		return 0, 0, fmt.Errorf("malformed region trailer: tag %d type %d count %d", ttag, ttyp, tcnt)
	}
	if want := -int64(il) * entrySize; toff != want {
		return 0, 0, fmt.Errorf("region trailer offset %d, want %d (region must cover all %d entries)", toff, want, il)
	}
	return 1, dl - regionCount, nil
}

// readN reads exactly n bytes, growing the buffer only as data arrives.
func readN(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != n {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}

func isRegionTag(t Tag) bool {
	return t == tagHeaderImage || t == tagHeaderSignatures || t == tagHeaderImmutable
}

// dataLength returns the number of bytes occupied by a value of type typ with
// count elements at the start of buf.
func dataLength(typ TagType, count uint32, buf []byte) (int, error) {
	if count == 0 || count > maxDataLength {
		return 0, fmt.Errorf("invalid count %d", count)
	}
	switch typ {
	case TypeString, TypeStringArray, TypeI18NString:
		if typ == TypeString && count != 1 {
			return 0, errors.New("string with count != 1")
		}
		n := 0
		for range count {
			j := bytes.IndexByte(buf[n:], 0)
			if j < 0 {
				return 0, errors.New("unterminated string")
			}
			n += j + 1
		}
		return n, nil
	default:
		sz := typ.size()
		if sz == 0 {
			return 0, fmt.Errorf("unsupported tag type %d", typ)
		}
		n := uint64(sz) * uint64(count)
		if n > uint64(len(buf)) {
			return 0, errors.New("data exceeds header bounds")
		}
		return int(n), nil
	}
}

// Get returns the entry for tag, or nil.
func (h *Header) Get(tag Tag) *Entry { return h.entries[tag] }

// Has reports whether the header contains tag.
func (h *Header) Has(tag Tag) bool { return h.entries[tag] != nil }

// Delete removes tag from the header.
func (h *Header) Delete(tag Tag) { delete(h.entries, tag) }

// Tags returns all tags present in the header, sorted ascending.
func (h *Header) Tags() []Tag {
	tags := make([]Tag, 0, len(h.entries))
	for t := range h.entries {
		tags = append(tags, t)
	}
	slices.Sort(tags)
	return tags
}

// Strings decodes a STRING, STRING_ARRAY or I18NSTRING entry.
func (e *Entry) Strings() []string {
	if e == nil {
		return nil
	}
	switch e.Type {
	case TypeString, TypeStringArray, TypeI18NString:
	default:
		return nil
	}
	parts := bytes.Split(e.Data, []byte{0})
	// Count is not trusted to match Data (an Entry can be built by hand):
	// never allocate for more values than Data can hold.
	out := make([]string, 0, min(int(e.Count), len(parts)))
	for i := 0; i < int(e.Count) && i < len(parts); i++ {
		out = append(out, string(parts[i]))
	}
	return out
}

// Ints decodes an integer entry of any width into int64 values.
func (e *Entry) Ints() []int64 {
	if e == nil {
		return nil
	}
	sz := e.Type.size()
	switch e.Type {
	case TypeChar, TypeInt8, TypeInt16, TypeInt32, TypeInt64:
	default:
		return nil
	}
	// Count is not trusted to match Data (an Entry can be built by hand):
	// decode at most as many values as Data holds.
	out := make([]int64, min(uint64(e.Count), uint64(len(e.Data)/sz)))
	for i := range out {
		b := e.Data[i*sz : (i+1)*sz]
		switch sz {
		case 1:
			out[i] = int64(b[0])
		case 2:
			out[i] = int64(binary.BigEndian.Uint16(b))
		case 4:
			out[i] = int64(binary.BigEndian.Uint32(b))
		case 8:
			out[i] = int64(binary.BigEndian.Uint64(b))
		}
	}
	return out
}

// String returns the first string value of tag, or "".
func (h *Header) String(tag Tag) string {
	s := h.Get(tag).Strings()
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// SetStrings stores values under tag with the given type, which must be
// TypeString (exactly one value), TypeStringArray or TypeI18NString.
func (h *Header) SetStrings(tag Tag, typ TagType, values ...string) error {
	switch typ {
	case TypeString:
		if len(values) != 1 {
			return fmt.Errorf("tag %d: STRING needs exactly one value", tag)
		}
	case TypeStringArray, TypeI18NString:
		if len(values) == 0 {
			h.Delete(tag)
			return nil
		}
	default:
		return fmt.Errorf("tag %d: type %d is not a string type", tag, typ)
	}
	var buf bytes.Buffer
	for _, v := range values {
		if bytes.IndexByte([]byte(v), 0) >= 0 {
			return fmt.Errorf("tag %d: value contains NUL byte", tag)
		}
		buf.WriteString(v)
		buf.WriteByte(0)
	}
	h.entries[tag] = &Entry{Tag: tag, Type: typ, Count: uint32(len(values)), Data: buf.Bytes()}
	return nil
}

// SetInt32s stores values under tag as an INT32 array.
func (h *Header) SetInt32s(tag Tag, values ...uint32) {
	if len(values) == 0 {
		h.Delete(tag)
		return
	}
	buf := make([]byte, 4*len(values))
	for i, v := range values {
		binary.BigEndian.PutUint32(buf[i*4:], v)
	}
	h.entries[tag] = &Entry{Tag: tag, Type: TypeInt32, Count: uint32(len(values)), Data: buf}
}

// SetInt64s stores values under tag as an INT64 array.
func (h *Header) SetInt64s(tag Tag, values ...uint64) {
	if len(values) == 0 {
		h.Delete(tag)
		return
	}
	buf := make([]byte, 8*len(values))
	for i, v := range values {
		binary.BigEndian.PutUint64(buf[i*8:], v)
	}
	h.entries[tag] = &Entry{Tag: tag, Type: TypeInt64, Count: uint32(len(values)), Data: buf}
}

// SetBin stores raw binary data under tag.
func (h *Header) SetBin(tag Tag, data []byte) {
	h.entries[tag] = &Entry{Tag: tag, Type: TypeBin, Count: uint32(len(data)), Data: append([]byte(nil), data...)}
}

// Bytes serializes the header, including the 8-byte magic, with a single
// region covering every entry (as rpmbuild produces). It does not check
// rpm's size limits; Encode does, and Package.Write uses it.
func (h *Header) Bytes() []byte {
	b, _ := h.encode(false)
	return b
}

// Signature headers have tighter limits than the main header (rpm's
// hdrblobRead).
const (
	maxSigIndexEntries = 32
	maxSigDataLength   = 64 << 20
)

// Encode is Bytes, but returns an error instead of a header rpm (and
// Read) would refuse: too many entries, too much data, or an entry with
// no values.
func (h *Header) Encode() ([]byte, error) { return h.encode(true) }

func (h *Header) encode(check bool) ([]byte, error) {
	tags := h.Tags()
	il := len(tags) + 1 // +1 for the region tag

	maxIL, maxDL := maxIndexEntries, maxDataLength
	what := "header"
	if h.regionTag == tagHeaderSignatures {
		maxIL, maxDL = maxSigIndexEntries, maxSigDataLength
		what = "signature header"
	}
	if check && il > maxIL {
		return nil, fmt.Errorf("%s would have %d entries; rpm allows at most %d", what, il, maxIL)
	}

	var data bytes.Buffer
	index := make([]byte, il*entrySize)
	for i, t := range tags {
		e := h.entries[t]
		if check && (e.Count == 0 || e.Count > maxDataLength) {
			return nil, fmt.Errorf("%s: tag %d has invalid count %d", what, t, e.Count)
		}
		// Pad to the natural alignment of the type.
		if a := e.Type.size(); a > 1 {
			for data.Len()%a != 0 {
				data.WriteByte(0)
			}
		}
		if check && data.Len()+len(e.Data)+entrySize > maxDL {
			return nil, fmt.Errorf("%s would exceed rpm's %d byte data limit (tag %d is %d bytes)", what, maxDL, t, len(e.Data))
		}
		putEntry(index[(i+1)*entrySize:], e.Tag, e.Type, int32(data.Len()), e.Count)
		data.Write(e.Data)
	}
	// Region trailer: an index entry whose negative offset spans the whole
	// index, stored as the last 16 bytes of the data area.
	trailerOff := data.Len()
	trailer := make([]byte, entrySize)
	putEntry(trailer, h.regionTag, TypeBin, int32(-il*entrySize), regionCount)
	data.Write(trailer)
	putEntry(index[0:], h.regionTag, TypeBin, int32(trailerOff), regionCount)

	out := make([]byte, 0, 16+len(index)+data.Len())
	out = append(out, headerMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(il))
	out = binary.BigEndian.AppendUint32(out, uint32(data.Len()))
	out = append(out, index...)
	out = append(out, data.Bytes()...)
	return out, nil
}

func putEntry(b []byte, tag Tag, typ TagType, off int32, count uint32) {
	binary.BigEndian.PutUint32(b[0:], uint32(tag))
	binary.BigEndian.PutUint32(b[4:], uint32(typ))
	binary.BigEndian.PutUint32(b[8:], uint32(off))
	binary.BigEndian.PutUint32(b[12:], count)
}
