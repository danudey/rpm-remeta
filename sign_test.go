package remeta

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/danudey/rpm-remeta/internal/rpmtest"
)

func readKeyFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(rpmtest.Key(name))
	must(t, err)
	return b
}

func publicKeys(t *testing.T) openpgp.EntityList {
	t.Helper()
	var all openpgp.EntityList
	for _, n := range []string{"rsa.pub.asc", "ed25519.pub.asc"} {
		el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(readKeyFile(t, n)))
		must(t, err)
		all = append(all, el...)
	}
	return all
}

func checkSig(t *testing.T, keys openpgp.EntityList, data, sig []byte) {
	t.Helper()
	if _, err := openpgp.CheckDetachedSignature(keys, bytes.NewReader(data), bytes.NewReader(sig), nil); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestLoadOpenPGPSigner(t *testing.T) {
	data := []byte("header bytes")
	for _, tc := range []struct {
		key string
		rsa bool
	}{{"rsa.sec.asc", true}, {"ed25519.sec.asc", false}} {
		t.Run(tc.key, func(t *testing.T) {
			armored := readKeyFile(t, tc.key)
			s, err := LoadOpenPGPSigner(bytes.NewReader(armored), nil)
			must(t, err)
			sig, err := s.Sign(t.Context(), data)
			must(t, err)
			checkSig(t, publicKeys(t), data, sig)
			if info, err := parseSignature(sig); err != nil || info.rsa != tc.rsa || len(info.fpr) == 0 {
				t.Errorf("parseSignature = %+v, %v", info, err)
			}

			// The same key in binary form.
			blk, err := armor.Decode(bytes.NewReader(armored))
			must(t, err)
			var bin bytes.Buffer
			_, err = bin.ReadFrom(blk.Body)
			must(t, err)
			if _, err := LoadOpenPGPSigner(&bin, nil); err != nil {
				t.Errorf("binary key: %v", err)
			}
		})
	}
}

func TestLoadOpenPGPSignerEncrypted(t *testing.T) {
	e := testEntity(t, packet.PubKeyAlgoEdDSA)
	must(t, e.EncryptPrivateKeys([]byte("s3cret"), nil))
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	must(t, err)
	must(t, e.SerializePrivateWithoutSigning(w, nil))
	must(t, w.Close())
	key := buf.Bytes()

	if _, err := LoadOpenPGPSigner(bytes.NewReader(key), nil); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("no passphrase: %v", err)
	}
	if _, err := LoadOpenPGPSigner(bytes.NewReader(key), []byte("wrong")); err == nil {
		t.Error("wrong passphrase accepted")
	}
	s, err := LoadOpenPGPSigner(bytes.NewReader(key), []byte("s3cret"))
	must(t, err)
	sig, err := s.Sign(t.Context(), []byte("x"))
	must(t, err)
	checkSig(t, openpgp.EntityList{e}, []byte("x"), sig)
}

func TestLoadOpenPGPSignerRejects(t *testing.T) {
	for name, in := range map[string][]byte{
		"public key only": readKeyFile(t, "rsa.pub.asc"),
		"garbage":         []byte("not a key"),
		"empty":           nil,
	} {
		if _, err := LoadOpenPGPSigner(bytes.NewReader(in), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseSignatureRejectsNonSignatures(t *testing.T) {
	if _, err := parseSignature([]byte("junk")); err == nil {
		t.Error("junk accepted")
	}
	// A valid packet that isn't a signature (a public key).
	blk, err := armor.Decode(bytes.NewReader(readKeyFile(t, "rsa.pub.asc")))
	must(t, err)
	var b bytes.Buffer
	_, err = b.ReadFrom(blk.Body)
	must(t, err)
	if _, err := parseSignature(b.Bytes()); err == nil {
		t.Error("public key packet accepted as signature")
	}
}

// gpgHome creates a throwaway gpg home with both test secret keys.
func gpgHome(t *testing.T) string {
	t.Helper()
	rpmtest.Need(t, "gpg")
	// gpg-agent's socket path must be short; t.TempDir() can be too long.
	home, err := os.MkdirTemp("", "remeta-gpg-")
	must(t, err)
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	rpmtest.Run(t, "gpg", "--homedir", home, "--batch", "--import", rpmtest.Key("rsa.sec.asc"), rpmtest.Key("ed25519.sec.asc"))
	return home
}

func TestGPGSigner(t *testing.T) {
	home := gpgHome(t)
	data := []byte("header bytes")
	for _, id := range []string{"rsa@example.invalid", "ed25519@example.invalid"} {
		s := &GPGSigner{KeyID: id, Homedir: home, ExtraArgs: []string{"--batch"}}
		sig, err := s.Sign(t.Context(), data)
		must(t, err)
		checkSig(t, publicKeys(t), data, sig)
	}

	_, err := (&GPGSigner{KeyID: "nobody@example.invalid", Homedir: home, ExtraArgs: []string{"--batch"}}).Sign(t.Context(), data)
	if err == nil || !strings.Contains(err.Error(), "gpg") {
		t.Errorf("unknown key: %v", err)
	}
	_, err = (&GPGSigner{Path: "/nonexistent/gpg"}).Sign(t.Context(), data)
	if err == nil {
		t.Error("missing gpg binary: no error")
	}
}
