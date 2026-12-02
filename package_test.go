package remeta

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

func writePkg(t *testing.T, p *Package, opts WriteOptions) ([]byte, *WriteResult) {
	t.Helper()
	var buf bytes.Buffer
	res, err := p.Write(t.Context(), &buf, opts)
	must(t, err)
	return buf.Bytes(), res
}

func saveRPM(t *testing.T, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.rpm")
	must(t, os.WriteFile(path, b, 0o644))
	return path
}

func fileSigner(t *testing.T, key string) Signer {
	t.Helper()
	s, err := LoadOpenPGPSigner(bytes.NewReader(readKeyFile(t, key+".sec.asc")), nil)
	must(t, err)
	return s
}

// changedTags lists main-header tags whose value differs between a and b.
func changedTags(a, b *Header) []Tag {
	var out []Tag
	for _, t := range slices.Compact(slices.Sorted(slices.Values(append(a.Tags(), b.Tags()...)))) {
		x, y := a.Get(t), b.Get(t)
		if x == nil || y == nil || x.Type != y.Type || x.Count != y.Count || !bytes.Equal(x.Data, y.Data) {
			out = append(out, t)
		}
	}
	return out
}

func TestUnmodifiedIsByteIdentical(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			p, in := openFixture(t, fx)
			// Sync with nothing to sync must not count as a modification.
			if n, _ := p.SyncSelfProvides(); n != 0 {
				t.Errorf("SyncSelfProvides changed %d", n)
			}
			// Setting a field to its current value isn't a modification either.
			must(t, p.Set(FieldName, p.Name()))
			out, res := writePkg(t, p, WriteOptions{})
			if res.Modified || res.Signed || res.SignatureRemoved {
				t.Errorf("result = %+v", res)
			}
			if !bytes.Equal(in, out) {
				t.Error("output differs from input")
			}
		})
	}
}

// edit makes a broad set of changes touching every editable area.
func edit(t *testing.T, p *Package) {
	must(t, p.Set(FieldName, "renamed"))
	must(t, p.Set(FieldVersion, "9.9"))
	must(t, p.Set(FieldRelease, "1.test"))
	p.SetEpoch(7)
	must(t, p.Set(FieldSummary, "Edited summary"))
	must(t, p.Set(FieldDescription, "Edited\ndescription"))
	must(t, p.Set(FieldDistURL, "https://edited.invalid"))
	must(t, p.Unset(FieldVendor))
	_, err := p.SyncSelfProvides()
	must(t, err)
	_, _, err = p.ClearDependencies(Conflicts)
	must(t, err)
	must(t, p.AddDependency(Conflicts, Dependency{Name: "newconflict", Flags: SenseLess, Version: "3"}))
	_, err = p.RemoveDependency(Requires, "explicitdep")
	must(t, err)
	must(t, p.AddDependency(Requires, Dependency{Name: "bash", Flags: SenseGreater | SenseEqual, Version: "5"}))
	must(t, p.AddDependency(Enhances, Dependency{Name: "more-enhanced"}))
}

// Tags edit() may change. Anything else changing is a bug.
var editTags = []Tag{
	TagName, TagVersion, TagRelease, TagEpoch, TagSummary, TagDescription, TagVendor, TagDistURL,
	TagProvideName, TagProvideFlags, TagProvideVersion,
	TagRequireName, TagRequireFlags, TagRequireVersion,
	TagConflictName, TagConflictFlags, TagConflictVersion,
	TagEnhanceName, TagEnhanceFlags, TagEnhanceVersion,
}

func TestEditFixtures(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		for _, signer := range []string{"", "rsa", "ed25519"} {
			name := fx.Name + "/resign=" + signer
			if signer == "" {
				name = fx.Name + "/strip"
			}
			t.Run(name, func(t *testing.T) {
				p, in := openFixture(t, fx)
				orig := &Header{entries: cloneEntries(p.Header.entries)}
				edit(t, p)
				var opts WriteOptions
				if signer != "" {
					opts.Signer = fileSigner(t, signer)
				}
				out, res := writePkg(t, p, opts)
				if !res.Modified || res.Signed != (signer != "") || res.SignatureRemoved != (fx.Signed() && signer == "") {
					t.Errorf("result = %+v", res)
				}

				q, err := Read(bytes.NewReader(out))
				must(t, err)

				// Only the tags we meant to touch changed.
				for _, tag := range changedTags(orig, q.Header) {
					if !slices.Contains(editTags, tag) {
						t.Errorf("unexpected change to tag %d", tag)
					}
				}
				// Payload copied verbatim.
				if !bytes.Equal(in[p.payloadOffset:], out[q.payloadOffset:]) {
					t.Error("payload bytes differ")
				}
				// Lead name follows the NEVR.
				if got := string(bytes.TrimRight(out[10:76], "\x00")); got != "renamed-7:9.9-1.test" {
					t.Errorf("lead name = %q", got)
				}
				// Signature tags: exactly the expected one.
				wantTag := map[string]Tag{"rsa": SigTagRSA, "ed25519": SigTagDSA}[signer]
				if fx.Format == 6 && signer != "" {
					wantTag = SigTagOpenPGP
				}
				for _, st := range signatureTags {
					if q.Signature.Has(st) != (st == wantTag) {
						t.Errorf("signature tag %d present=%v", st, q.Signature.Has(st))
					}
				}
				if wantTag != 0 {
					sig := q.Signature.Get(wantTag).Data
					if wantTag == SigTagOpenPGP {
						sig, err = base64.StdEncoding.DecodeString(q.Signature.Get(wantTag).Strings()[0])
						must(t, err)
					}
					checkSig(t, publicKeys(t), q.origHeaderRaw, sig)
				}
				// Non-signature tags in the signature header are kept.
				for _, st := range p.Signature.Tags() {
					if !slices.Contains(signatureTags, st) && !q.Signature.Has(st) {
						t.Errorf("signature header lost tag %d", st)
					}
				}

				// The real rpm tools agree.
				path := saveRPM(t, out)
				wantSigs := 0
				if signer != "" {
					wantSigs = 1
				}
				rpmtest.TestKeyring(t).MustVerify(t, path, wantSigs)
				got := rpmtest.Query(t, path, "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}|%{DESCRIPTION}|%{VENDOR}|%{DISTURL}|%{LICENSE}")
				want := "renamed|7|9.9|1.test|x86_64|Edited summary|Edited\ndescription|(none)|https://edited.invalid|MIT"
				if got != want {
					t.Errorf("rpm -qp:\n got %q\nwant %q", got, want)
				}
				if got := rpmtest.Deps(t, path, "conflicts"); !slices.Equal(got, []string{"newconflict < 3"}) {
					t.Errorf("conflicts = %q", got)
				}
				if got := rpmtest.Deps(t, path, "provides"); !slices.Contains(got, "renamed = 7:9.9-1.test") || !slices.Contains(got, "renamed(x86-64) = 7:9.9-1.test") {
					t.Errorf("provides = %q", got)
				}
				reqs := rpmtest.Deps(t, path, "requires")
				if !slices.Contains(reqs, "bash >= 5") || slices.Contains(reqs, "explicitdep >= 2.0") || !slices.Contains(reqs, "config(renamed) = 7:9.9-1.test") {
					t.Errorf("requires = %q", reqs)
				}
				if !bytes.Equal(rpmtest.Payload(t, fx.Path), rpmtest.Payload(t, path)) {
					t.Error("rpm2cpio payload differs")
				}
				rpmtest.InstallTest(t, path)
			})
		}
	}
}

// Re-signing without other changes leaves the main header untouched and
// replaces the old signature.
func TestResignOnly(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			p, in := openFixture(t, fx)
			out, res := writePkg(t, p, WriteOptions{Signer: fileSigner(t, "ed25519")})
			// v6 keeps signatures by other keys; v4 has room for one only.
			wantSigs, wantReplaced := 1, false
			switch fx.Name {
			case "v6-rsa":
				wantSigs = 2
			case "v4-rsa":
				wantReplaced = true
			}
			if res.Modified || !res.Signed || res.SignatureRemoved || res.SignaturesReplaced != wantReplaced || res.SignatureAlgorithm != "EdDSA" {
				t.Errorf("result = %+v", res)
			}
			q, err := Read(bytes.NewReader(out))
			must(t, err)
			if !bytes.Equal(q.origHeaderRaw, p.origHeaderRaw) || !bytes.Equal(in[:leadSize], out[:leadSize]) {
				t.Error("header or lead changed")
			}
			rpmtest.TestKeyring(t).MustVerify(t, saveRPM(t, out), wantSigs)

			// Signing again with a key that already signed replaces
			// that signature rather than adding a duplicate.
			_, res = writePkg(t, q, WriteOptions{Signer: fileSigner(t, "ed25519")})
			if res.SignaturesReplaced {
				t.Errorf("re-signing with the same key: %+v", res)
			}
		})
	}
}

func TestWriteTwice(t *testing.T) {
	for _, fx := range rpmtest.Fixtures(t) {
		if !fx.Signed() {
			continue
		}
		p, _ := openFixture(t, fx)
		must(t, p.Set(FieldRelease, "99"))
		a, ra := writePkg(t, p, WriteOptions{})
		b, rb := writePkg(t, p, WriteOptions{})
		if !bytes.Equal(a, b) {
			t.Errorf("%s: second write differs", fx.Name)
		}
		if *ra != *rb || !rb.SignatureRemoved {
			t.Errorf("%s: results differ: %+v vs %+v", fx.Name, ra, rb)
		}
	}
}

func TestReadRejects(t *testing.T) {
	fx := rpmtest.Fixtures(t)[0]
	_, good := openFixture(t, fx)
	p, _ := openFixture(t, fx)
	sigEnd := int64(leadSize) + int64(len(p.origSigRaw)) + padding(int64(len(p.origSigRaw)))

	mod := func(f func(b []byte) []byte) []byte { return f(slices.Clone(good)) }
	for _, tc := range []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, "lead"},
		{"short lead", good[:50], "lead"},
		{"not rpm", mod(func(b []byte) []byte { b[0] = 'X'; return b }), "not an RPM"},
		{"old lead", mod(func(b []byte) []byte { b[4] = 2; return b }), "lead version"},
		{"bad sig type", mod(func(b []byte) []byte { b[79] = 1; return b }), "signature type"},
		{"truncated signature", good[:leadSize+20], "signature header"},
		{"truncated padding", good[:sigEnd-1], "padding"}, // fixture's sig header needs padding
		{"truncated header", good[:sigEnd+100], "main header"},
		{"corrupt header magic", mod(func(b []byte) []byte { b[sigEnd] = 0; return b }), "main header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Read(bytes.NewReader(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}

	// A header without a name is rejected.
	h := newHeader(tagHeaderImmutable)
	must(t, h.SetStrings(TagVersion, TypeString, "1"))
	must(t, h.SetStrings(TagRelease, TypeString, "1"))
	b := append(slices.Clone(good[:sigEnd]), h.Bytes()...)
	if _, err := Read(bytes.NewReader(b)); err == nil || !strings.Contains(err.Error(), "lacks tag 1000") {
		t.Errorf("nameless header: %v", err)
	}

	if _, _, err := OpenFile(filepath.Join(t.TempDir(), "missing.rpm")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("OpenFile missing: %v", err)
	}
	bad := saveRPM(t, []byte("junk"))
	if _, _, err := OpenFile(bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("OpenFile junk: error should name the file: %v", err)
	}
}

// errWriter fails after n bytes.
type errWriter struct{ n int }

func (w *errWriter) Write(b []byte) (int, error) {
	if len(b) > w.n {
		return 0, errors.New("disk full")
	}
	w.n -= len(b)
	return len(b), nil
}

func TestWriteErrors(t *testing.T) {
	fx := rpmtest.Fixtures(t)[0]
	p, in := openFixture(t, fx)
	must(t, p.Set(FieldRelease, "2"))
	for _, n := range []int{0, leadSize, leadSize + 10, len(in) - 10} {
		if _, err := p.Write(t.Context(), &errWriter{n: n}, WriteOptions{}); err == nil {
			t.Errorf("write failing after %d bytes: no error", n)
		}
	}
	if _, err := p.Write(t.Context(), io.Discard, WriteOptions{Signer: badSigner{}}); err == nil || !strings.Contains(err.Error(), "signing") {
		t.Errorf("failing signer: %v", err)
	}
	if _, err := p.Write(t.Context(), io.Discard, WriteOptions{Signer: junkSigner{}}); err == nil || !strings.Contains(err.Error(), "invalid OpenPGP signature") {
		t.Errorf("junk signer: %v", err)
	}
}

type badSigner struct{}

func (badSigner) Sign(context.Context, []byte) ([]byte, error) { return nil, errors.New("hsm offline") }

type junkSigner struct{}

func (junkSigner) Sign(context.Context, []byte) ([]byte, error) { return []byte("junk"), nil }

// zeroPayload is a ReadSeeker over a fixture's leading bytes followed by a
// large run of zeros, to exercise >4 GiB size handling without disk use.
type zeroPayload struct {
	head []byte
	size int64
	off  int64
}

func (z *zeroPayload) Read(b []byte) (int, error) {
	if z.off >= z.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(b)), z.size-z.off))
	for i := range n {
		if o := z.off + int64(i); o < int64(len(z.head)) {
			b[i] = z.head[o]
		} else {
			b[i] = 0
		}
	}
	z.off += int64(n)
	return n, nil
}

func (z *zeroPayload) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		z.off = off
	case io.SeekCurrent:
		z.off += off
	case io.SeekEnd:
		z.off = z.size + off
	}
	return z.off, nil
}

// TestLargePackageSize switches SIZE to LONGSIZE once header+payload no
// longer fits in 32 bits.
func TestLargePackageSize(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 4 GiB")
	}
	in := buildRPM(t, false, nil)
	p, err := Read(bytes.NewReader(in))
	must(t, err)
	p.Signature.Delete(SigTagMD5) // would hash 4 GiB
	// Re-serialize so the source carries the MD5-less signature.
	var src bytes.Buffer
	_, err = p.Write(t.Context(), &src, WriteOptions{Signer: nil})
	must(t, err)

	big := &zeroPayload{head: src.Bytes(), size: int64(src.Len()) + 1<<32}
	// The zero padding breaks SIZE, MD5 and the payload digest on purpose.
	q, err := ReadWithOptions(big, ReadOptions{SkipPayloadVerification: true})
	must(t, err)
	if !q.Signature.Has(SigTagSize) {
		t.Fatal("test package lacks SIZE")
	}
	must(t, q.Set(FieldRelease, "2"))
	var cw countWriter
	_, err = q.Write(t.Context(), &cw, WriteOptions{})
	must(t, err)
	if q.Signature.Has(SigTagSize) || !q.Signature.Has(SigTagLongSize) {
		t.Fatalf("SIZE not converted to LONGSIZE: %v", q.Signature.Tags())
	}
	hdr := q.Header.Bytes()
	if got, want := q.Signature.Get(SigTagLongSize).Ints()[0], int64(len(hdr))+big.size-q.payloadOffset; got != want {
		t.Errorf("LONGSIZE = %d, want %d", got, want)
	}
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(b []byte) (int, error) { c.n += int64(len(b)); return len(b), nil }

// FuzzRead checks that arbitrary files never panic Read, and that anything
// Read accepts can be edited and written back out and read again.
func FuzzRead(f *testing.F) {
	for _, fx := range []string{"v4", "v6-ed25519"} {
		if b, err := os.ReadFile(filepath.Join(rpmtest.Testdata(), "remeta-fixture-1.4.2-3.fx.x86_64."+fx+".rpm")); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Read(bytes.NewReader(b))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if _, err := p.Write(t.Context(), &out, WriteOptions{}); err != nil {
			t.Fatalf("unmodified write: %v", err)
		}
		if !bytes.Equal(out.Bytes(), b) {
			t.Fatal("unmodified write not byte-identical")
		}
		for _, k := range DepKinds {
			p.ClearDependencies(k)
		}
		p.Set(FieldSummary, "fuzzed")
		out.Reset()
		if _, err := p.Write(t.Context(), &out, WriteOptions{}); err != nil {
			t.Fatalf("modified write: %v", err)
		}
		if _, err := Read(bytes.NewReader(out.Bytes())); err != nil {
			t.Fatalf("re-reading modified output: %v", err)
		}
	})
}
