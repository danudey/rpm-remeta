package remeta

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
)

const leadSize = 96

var leadMagic = []byte{0xed, 0xab, 0xee, 0xdb}

// Package is an RPM package whose header metadata can be edited. The payload
// is never decoded; it is copied verbatim from the source on write.
type Package struct {
	// Signature is the signature header. It is rebuilt on write; edit it
	// directly only if you know what you are doing.
	Signature *Header
	// Header is the main (immutable) package header.
	Header *Header

	lead          []byte
	src           io.ReadSeeker
	payloadOffset int64

	origSigRaw    []byte // signature header bytes as read (no padding)
	origSigPad    []byte // the padding after it, as read (normally zeros)
	origHeaderRaw []byte // main header bytes as read
	origEntries   map[Tag]*Entry

	origName   string
	origEVR    string
	origSigned bool // whether the input carried an OpenPGP signature
}

// Read parses the lead, signature header and main header of the RPM in r.
// r must remain open and unmodified until the Package has been written,
// because the payload is streamed from it.
//
// Before returning, Read checks the package's integrity: the header
// structures are well formed (as rpm requires), every header digest in the
// signature header matches the main header, and the payload matches the
// sizes and digests that describe it (which reads the whole payload). Use
// ReadWithOptions to relax these checks.
func Read(r io.ReadSeeker) (*Package, error) {
	return readPackage(r, ReadOptions{})
}

func readPackage(r io.ReadSeeker, opts ReadOptions) (*Package, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	lead := make([]byte, leadSize)
	n, err := io.ReadFull(r, lead)
	if n < len(leadMagic) || !bytes.Equal(lead[:len(leadMagic)], leadMagic) {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("reading lead: %w", err)
		}
		return nil, errors.New("not an RPM file (bad lead magic)")
	}
	if err != nil {
		return nil, fmt.Errorf("reading lead: %w", err)
	}
	if lead[4] != 3 && lead[4] != 4 {
		return nil, fmt.Errorf("unsupported RPM lead version %d", lead[4])
	}
	if t := binary.BigEndian.Uint16(lead[6:8]); t > 1 {
		return nil, fmt.Errorf("unsupported RPM lead type %d", t)
	}
	if binary.BigEndian.Uint16(lead[78:80]) != 5 {
		return nil, errors.New("unsupported RPM signature type")
	}

	var sigRaw bytes.Buffer
	sig, sigLen, err := readHeaderOpts(io.TeeReader(r, &sigRaw), tagHeaderSignatures, opts.AllowNoRegion)
	if err != nil {
		return nil, fmt.Errorf("signature header: %w", err)
	}
	sigPad := make([]byte, padding(sigLen))
	if _, err := io.ReadFull(r, sigPad); err != nil {
		return nil, fmt.Errorf("signature padding: %w", err)
	}

	var hdrRaw bytes.Buffer
	hdr, hdrLen, err := readHeaderOpts(io.TeeReader(r, &hdrRaw), tagHeaderImmutable, opts.AllowNoRegion)
	if err != nil {
		return nil, fmt.Errorf("main header: %w", err)
	}
	for _, t := range []Tag{TagName, TagVersion, TagRelease} {
		if hdr.String(t) == "" {
			return nil, fmt.Errorf("main header lacks tag %d", t)
		}
	}

	p := &Package{
		Signature:     sig,
		Header:        hdr,
		lead:          lead,
		src:           r,
		payloadOffset: leadSize + sigLen + padding(sigLen) + hdrLen,
		origSigRaw:    sigRaw.Bytes(),
		origSigPad:    sigPad,
		origHeaderRaw: hdrRaw.Bytes(),
		origEntries:   cloneEntries(hdr.entries),
	}
	if err := p.verify(opts); err != nil {
		return nil, err
	}
	p.origName = p.Name()
	p.origEVR = p.EVR()
	p.origSigned = p.Signed()
	return p, nil
}

func padding(n int64) int64 { return (8 - n%8) % 8 }

func cloneEntries(m map[Tag]*Entry) map[Tag]*Entry {
	out := make(map[Tag]*Entry, len(m))
	for t, e := range m {
		c := *e
		c.Data = slices.Clone(e.Data)
		out[t] = &c
	}
	return out
}

// Modified reports whether the main header differs from what was read.
func (p *Package) Modified() bool {
	return !maps.EqualFunc(p.origEntries, p.Header.entries, func(a, b *Entry) bool {
		return a.Tag == b.Tag && a.Type == b.Type && a.Count == b.Count && bytes.Equal(a.Data, b.Data)
	})
}

// Signed reports whether the package carries any OpenPGP signature.
func (p *Package) Signed() bool {
	for _, t := range signatureTags {
		if p.Signature.Has(t) {
			return true
		}
	}
	return false
}

// WriteOptions controls how a Package is written.
type WriteOptions struct {
	// Signer, if set, is used to sign the (possibly modified) header. When
	// nil and the header was modified, existing signatures are removed.
	Signer Signer
}

// WriteResult describes what Write did to the package's signatures.
type WriteResult struct {
	// SignatureRemoved is true when the input carried signatures that were
	// invalidated by the edit and dropped without replacement.
	SignatureRemoved bool
	// Signed is true when a new signature was added.
	Signed bool
	// Modified is true when the main header was changed.
	Modified bool
	// SignaturesReplaced is true when the package carried signatures by
	// other keys that the new signature replaced. Signing an unmodified
	// rpm v6 package adds to its signatures instead (a signature by the
	// same key is replaced), so this is false then.
	SignaturesReplaced bool
	// SignatureAlgorithm names the public key algorithm of the new
	// signature ("RSA", "EdDSA", "Ed25519", ...) when Signed is true.
	SignatureAlgorithm string
}

// Write writes the package to w. ctx is passed to opts.Signer.
func (p *Package) Write(ctx context.Context, w io.Writer, opts WriteOptions) (*WriteResult, error) {
	res := &WriteResult{Modified: p.Modified()}

	hdrBytes := p.origHeaderRaw
	if res.Modified {
		// Keep the rpmlib() requirements in step with what the edits
		// introduced, as rpmbuild would.
		if err := p.addRPMLibFeatures(); err != nil {
			return nil, err
		}
		var err error
		if hdrBytes, err = p.Header.Encode(); err != nil {
			return nil, err
		}
	}

	sigBytes, sigPad := p.origSigRaw, p.origSigPad
	if res.Modified || opts.Signer != nil {
		replaced, algo, err := p.rebuildSignature(ctx, hdrBytes, res.Modified, opts.Signer)
		if err != nil {
			return nil, err
		}
		res.Signed = opts.Signer != nil
		res.SignaturesReplaced, res.SignatureAlgorithm = replaced, algo
		// Compare with the input, not p.Signature: a previous Write may
		// already have stripped it.
		res.SignatureRemoved = p.origSigned && !res.Signed
		if sigBytes, err = p.Signature.Encode(); err != nil {
			return nil, err
		}
		sigPad = make([]byte, padding(int64(len(sigBytes))))
	}

	lead := slices.Clone(p.lead)
	if res.Modified {
		// The lead's name field is informational; keep it consistent.
		name := make([]byte, 66)
		copy(name[:65], p.NEVR())
		copy(lead[10:76], name)
	}

	if _, err := w.Write(lead); err != nil {
		return nil, err
	}
	if _, err := w.Write(sigBytes); err != nil {
		return nil, err
	}
	if _, err := w.Write(sigPad); err != nil {
		return nil, err
	}
	if _, err := w.Write(hdrBytes); err != nil {
		return nil, err
	}
	if _, err := p.src.Seek(p.payloadOffset, io.SeekStart); err != nil {
		return nil, err
	}
	if _, err := io.Copy(w, p.src); err != nil {
		return nil, fmt.Errorf("copying payload: %w", err)
	}
	return res, nil
}

// rebuildSignature refreshes digests and sizes in the signature header for
// the new main header and either re-signs or drops OpenPGP signatures. When
// an unmodified rpm v6 package is signed, the new signature is added to the
// existing ones (replacing one by the same key); otherwise every existing
// signature goes. It reports whether signatures by other keys were
// replaced, and the new signature's algorithm.
func (p *Package) rebuildSignature(ctx context.Context, hdr []byte, modified bool, signer Signer) (replaced bool, algo string, err error) {
	sig := p.Signature
	hadV6 := sig.Has(SigTagOpenPGP)
	prior := existingSignatures(sig)
	addSig := signer != nil && !modified && p.FormatVersion() >= 6
	if !addSig {
		for _, t := range signatureTags {
			sig.Delete(t)
		}
	}

	payloadSize, err := p.src.Seek(0, io.SeekEnd)
	if err != nil {
		return false, "", err
	}
	payloadSize -= p.payloadOffset
	total := uint64(len(hdr)) + uint64(payloadSize)

	// Header digests: refresh whichever the package carries; make sure at
	// least SHA256 is present.
	if sig.Has(SigTagSHA1) {
		s := sha1.Sum(hdr)
		_ = sig.SetStrings(SigTagSHA1, TypeString, hex.EncodeToString(s[:]))
	}
	if sig.Has(SigTagSHA256) || !sig.Has(SigTagSHA3_256) {
		s := sha256.Sum256(hdr)
		_ = sig.SetStrings(SigTagSHA256, TypeString, hex.EncodeToString(s[:]))
	}
	if sig.Has(SigTagSHA3_256) {
		s := sha3.Sum256(hdr)
		_ = sig.SetStrings(SigTagSHA3_256, TypeString, hex.EncodeToString(s[:]))
	}

	// Header+payload size (v4 packages only; v6 keeps sizes in the header).
	switch {
	case sig.Has(SigTagLongSize) || (sig.Has(SigTagSize) && total > 0xffffffff):
		sig.Delete(SigTagSize)
		sig.SetInt64s(SigTagLongSize, total)
	case sig.Has(SigTagSize):
		sig.SetInt32s(SigTagSize, uint32(total))
	}

	// Legacy MD5 over header+payload.
	if sig.Has(SigTagMD5) {
		h := md5.New()
		h.Write(hdr)
		if _, err := p.src.Seek(p.payloadOffset, io.SeekStart); err != nil {
			return false, "", err
		}
		if _, err := io.Copy(h, p.src); err != nil {
			return false, "", fmt.Errorf("hashing payload: %w", err)
		}
		sig.SetBin(SigTagMD5, h.Sum(nil))
	}

	if signer == nil {
		return false, "", nil
	}
	sigPkt, err := signer.Sign(ctx, hdr)
	if err != nil {
		return false, "", fmt.Errorf("signing header: %w", err)
	}
	info, err := parseSignature(sigPkt)
	if err != nil {
		return false, "", fmt.Errorf("signer returned an invalid OpenPGP signature: %w", err)
	}
	b64 := base64.StdEncoding.EncodeToString(sigPkt)

	if addSig {
		// The header is unchanged, so existing signatures stay valid:
		// add ours, dropping an older one by the same key.
		var keep []string
		for _, s := range sig.Get(SigTagOpenPGP).Strings() {
			if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
				if old, err := parseSignature(raw); err == nil && old.sameKey(info) {
					continue
				}
			}
			keep = append(keep, s)
		}
		_ = sig.SetStrings(SigTagOpenPGP, TypeStringArray, append(keep, b64)...)
		return false, info.algo, nil
	}

	for _, old := range prior {
		if oi, err := parseSignature(old); err != nil || !oi.sameKey(info) {
			replaced = true
		}
	}
	// rpm v6 packages store base64 signatures in the OPENPGP tag; v4
	// packages use the RSA/DSA tags (DSA for every non-RSA algorithm).
	if p.FormatVersion() >= 6 || hadV6 {
		_ = sig.SetStrings(SigTagOpenPGP, TypeStringArray, b64)
	}
	if p.FormatVersion() < 6 {
		if info.rsa {
			sig.SetBin(SigTagRSA, sigPkt)
		} else {
			sig.SetBin(SigTagDSA, sigPkt)
		}
	}
	return replaced, info.algo, nil
}

// existingSignatures returns the OpenPGP signature packets in a signature
// header.
func existingSignatures(sig *Header) [][]byte {
	var out [][]byte
	for _, t := range signatureTags {
		e := sig.Get(t)
		switch {
		case e == nil:
		case t == SigTagOpenPGP:
			for _, s := range e.Strings() {
				raw, err := base64.StdEncoding.DecodeString(s)
				if err != nil {
					raw = []byte(s) // unparseable: counts as another key
				}
				out = append(out, raw)
			}
		default:
			out = append(out, e.Data)
		}
	}
	return out
}

// FormatVersion returns the RPM package format version (4 or 6).
func (p *Package) FormatVersion() int {
	if v := p.Header.Get(TagRPMFormat).Ints(); len(v) > 0 {
		return int(v[0])
	}
	return 4
}

// OpenFile opens and parses the RPM at path. Call Close when done.
func OpenFile(path string) (*Package, *os.File, error) {
	return OpenFileWithOptions(path, ReadOptions{})
}
