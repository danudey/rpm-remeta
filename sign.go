package remeta

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Signer produces a binary (non-armored) OpenPGP detached signature over
// data. Implement it to sign with an HSM, KMS, remote service, etc.
// Implementations that do I/O should stop when ctx is cancelled.
type Signer interface {
	Sign(ctx context.Context, data []byte) ([]byte, error)
}

// OpenPGPSigner signs in-process with an OpenPGP private key.
type OpenPGPSigner struct {
	Entity *openpgp.Entity
}

// Sign implements Signer.
func (s *OpenPGPSigner) Sign(_ context.Context, data []byte) ([]byte, error) {
	var buf bytes.Buffer
	cfg := &packet.Config{DefaultHash: crypto.SHA256}
	if err := openpgp.DetachSign(&buf, s.Entity, bytes.NewReader(data), cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// LoadOpenPGPSigner reads an armored or binary OpenPGP secret key from r.
// If the key is passphrase-protected, passphrase is used to unlock it.
func LoadOpenPGPSigner(r io.Reader, passphrase []byte) (*OpenPGPSigner, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	ents, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(raw))
	if err != nil {
		ents, err = openpgp.ReadKeyRing(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parsing OpenPGP key: %w", err)
		}
	}
	for _, e := range ents {
		if e.PrivateKey == nil {
			continue
		}
		if _, ok := e.SigningKey(time.Now()); !ok {
			continue
		}
		if e.PrivateKey.Encrypted || anySubkeyEncrypted(e) {
			if len(passphrase) == 0 {
				return nil, errors.New("OpenPGP key is passphrase-protected; no passphrase given")
			}
			if err := e.DecryptPrivateKeys(passphrase); err != nil {
				return nil, fmt.Errorf("unlocking OpenPGP key: %w", err)
			}
		}
		return &OpenPGPSigner{Entity: e}, nil
	}
	return nil, errors.New("no usable OpenPGP secret signing key found")
}

func anySubkeyEncrypted(e *openpgp.Entity) bool {
	for _, s := range e.Subkeys {
		if s.PrivateKey != nil && s.PrivateKey.Encrypted {
			return true
		}
	}
	return false
}

// GPGSigner signs by invoking the gpg binary, so keys held by gpg-agent,
// smartcards, etc. can be used.
type GPGSigner struct {
	// KeyID is passed to gpg --local-user (key ID, fingerprint or user ID).
	KeyID string
	// Path to gpg; defaults to "gpg".
	Path string
	// Homedir, if set, is passed as --homedir.
	Homedir string
	// ExtraArgs are appended to the gpg command line.
	ExtraArgs []string
}

// Sign implements Signer.
func (g *GPGSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	path := g.Path
	if path == "" {
		path = "gpg"
	}
	args := []string{"--no-armor", "--detach-sign", "--digest-algo", "sha256", "--output", "-"}
	if g.Homedir != "" {
		args = append(args, "--homedir", g.Homedir)
	}
	if g.KeyID != "" {
		args = append(args, "--local-user", g.KeyID)
	}
	args = append(args, g.ExtraArgs...)
	// No deadline of our own: a gpg-agent pinentry prompt can legitimately
	// wait on the user. Cancelling ctx kills gpg.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(data)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out.Bytes(), nil
}

// sigInfo describes an OpenPGP signature packet.
type sigInfo struct {
	rsa   bool   // made with an RSA key (rpm v4 stores those under another tag)
	algo  string // public key algorithm, e.g. "RSA" or "EdDSA"
	fpr   []byte // issuer fingerprint, if the packet has one
	keyID uint64 // issuer key ID, if hasID
	hasID bool
}

// sameKey reports whether two signatures were made by the same key.
func (s sigInfo) sameKey(o sigInfo) bool {
	if len(s.fpr) > 0 && len(o.fpr) > 0 {
		return bytes.Equal(s.fpr, o.fpr)
	}
	return s.hasID && o.hasID && s.keyID == o.keyID
}

// parseSignature parses a binary OpenPGP signature packet.
func parseSignature(sig []byte) (sigInfo, error) {
	p, err := packet.Read(bytes.NewReader(sig))
	if err != nil {
		return sigInfo{}, err
	}
	s, ok := p.(*packet.Signature)
	if !ok {
		return sigInfo{}, fmt.Errorf("got %T, not an OpenPGP signature", p)
	}
	info := sigInfo{fpr: s.IssuerFingerprint}
	if s.IssuerKeyId != nil {
		info.keyID, info.hasID = *s.IssuerKeyId, true
	}
	switch s.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
		info.rsa, info.algo = true, "RSA"
	case packet.PubKeyAlgoDSA:
		info.algo = "DSA"
	case packet.PubKeyAlgoECDSA:
		info.algo = "ECDSA"
	case packet.PubKeyAlgoEdDSA:
		info.algo = "EdDSA"
	case packet.PubKeyAlgoEd25519:
		info.algo = "Ed25519"
	case packet.PubKeyAlgoEd448:
		info.algo = "Ed448"
	default:
		info.algo = fmt.Sprintf("algorithm %d", s.PubKeyAlgo)
	}
	return info, nil
}
