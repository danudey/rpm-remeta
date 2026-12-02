# rpm-remeta

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/danudey/rpm-remeta/badge)](https://scorecard.dev/viewer/?uri=github.com/danudey/rpm-remeta)

Edit the metadata of an existing RPM (name, version, release, epoch, summary,
dependencies, ...) without rebuilding it. The payload is copied unchanged.
Works with rpm v4 and v6 packages.

## CLI

```sh
go install github.com/danudey/rpm-remeta/cmd/rpm-remeta@latest

# Inspect
rpm-remeta --show foo-1.0-1.x86_64.rpm

# Rename and re-version; writes foo-nightly-1.1-0.1.x86_64.rpm next to the input
rpm-remeta --name foo-nightly --version 1.1 --release 0.1 foo-1.0-1.x86_64.rpm

# Dependencies (repeatable). Removals run before additions regardless of
# flag order. '*' removes everything except deps rpmbuild generated itself.
rpm-remeta -o out.rpm --add-requires "bash >= 5" --remove-requires /bin/sh \
    --add-conflicts foo --add-obsoletes "foo < 1.1" foo-1.0-1.x86_64.rpm

# Re-sign with a key file, or via gpg/gpg-agent
rpm-remeta --release 2 --sign-key key.asc --sign-passphrase-file pass.txt in.rpm
rpm-remeta --release 2 --gpg-name releases@example.com in.rpm
```

### Shell completion

```sh
source <(rpm-remeta completion bash)    # bash (add to ~/.bashrc)
source <(rpm-remeta completion zsh)     # zsh  (add to ~/.zshrc)
rpm-remeta completion fish | source     # fish
```

Once the input RPM is on the command line, values complete from it:
`--remove-conflicts <TAB>` lists the package's conflicts (with versions,
and `[auto]` for rpmbuild-generated entries), `--name <TAB>` offers the
current name, `--unset <TAB>` lists the optional fields that are set, and
`--gpg-name <TAB>` lists your gpg secret keys. The input itself completes
to `*.rpm` files.

Editable: `name version release epoch summary description group license
vendor packager url bugurl distribution disturl disttag buildhost sourcerpm
buildtime`, plus `requires provides conflicts obsoletes recommends suggests
supplements enhances`. Run `rpm-remeta -h` for all flags.

Not editable (by design): architecture, OS, rpm version, payload format,
file lists, scripts.

Behaviour worth knowing:

- **Signatures.** Any header change invalidates existing signatures. Without
  `--sign-key`/`--gpg-name` they are removed and a warning is printed.
  Signing replaces existing signatures (with a warning when they were made
  by other keys), except that signing an otherwise unchanged rpm v6 package
  adds the new signature to the ones it has.
- **EdDSA on rpm v4 packages.** rpm older than 4.16 (e.g. EL8's rpm 4.14)
  cannot verify EdDSA (Ed25519) signatures: it reports the header signature
  as BAD and refuses to install the package. Packages signed by `rpmsign`
  behave the same. Sign v4 packages meant for those systems with an RSA key;
  rpm-remeta warns when it signs a v4 package with an EdDSA key.
- **Validation.** Values are checked the way rpmbuild checks a spec file:
  names, versions and releases use rpmbuild's character sets, no field may
  contain control characters, and dependencies follow rpmbuild's syntax.
  Rich dependencies such as `"(foo >= 2 if bar)"` are supported. Edits that
  introduce `~` or `^` in a version, or a rich dependency, add the
  matching `rpmlib()` requirement as rpmbuild would.
- **Self-provides.** After a name/EVR change, `name = EVR`,
  `name(isa) = EVR` (isa being rpm's ISA marker, e.g. `x86-64`) and
  `config(name) = EVR` provides/requires are updated; other `name(...)`
  provides are left alone. Disable with `--no-sync-provides`.
- **Default output name.** `NAME-VERSION-RELEASE.ARCH.rpm` (`.src.rpm` or
  `.nosrc.rpm` for source packages) next to the input. If those values would
  not make a plain file name (a `/`, a leading `.`, control characters),
  rpm-remeta refuses and asks for `-o`.
- **sourcerpm.** It cannot be removed from a binary package (rpm would then
  treat it as a source package) or set to an empty value.
- **`--remove-KIND '*'`** keeps dependencies rpmbuild added on its own:
  `rpmlib(...)`, scriptlet interpreters (`/bin/sh`), generator output
  (sonames, `rtld(GNU_HASH)`, script interpreters), `config(name)`, and the
  `name` / `name(arch)` self-provides. Remove those by name if you really mean
  to (e.g. `--remove-requires 'rpmlib(PayloadIsZstd)'`).
- **No changes** produces a byte-identical copy.
- **Atomic output.** The output path only ever holds the old file or the
  complete new one. On Linux the new file is an anonymous `O_TMPFILE` inode
  linked into place after fsync; elsewhere (or on filesystems without
  `O_TMPFILE`) it is a hidden `os.CreateTemp` file renamed over the target.
  Without `-f`, nothing at the output path is ever replaced, not even a
  dangling symlink.
- **Permissions.** A new output file gets the input's permissions, limited
  by the umask (never wider than the input). `--in-place` keeps the file's
  permissions and, where allowed, its owner and group. It follows a symlink
  and replaces its target, but as the file is replaced rather than rewritten,
  hard links to it are broken and extended attributes, ACLs and SELinux
  labels are not kept.

## Testing

```sh
make test        # unit + functional tests (~15s); fails if rpm tools are missing
make race        # same under the race detector
make fuzz        # fuzz the header and package parsers (FUZZTIME=60s each)
make cover       # combined unit + CLI subprocess coverage
make fixtures    # regenerate testdata/ RPMs (needs rpm >= 6, rpmbuild, rpmsign, gpg)
```

`go test ./...` also works; tests needing `rpm`, `rpmkeys` or `rpm2cpio`
skip when those are missing unless `RPM_REMETA_REQUIRE_TOOLS=1` is set.

Fixtures in `testdata/` cover rpm v4 and v6, each unsigned, RSA-signed and
Ed25519-signed (`testdata/remeta-fixture.spec`, built by
`testdata/generate.sh`). The keys in `testdata/keys/` are throwaway test
keys with no passphrase. Never trust them for anything else.

Every edit test checks the result with the real rpm tools: `rpmkeys -Kv`
(digests and signatures), `rpm -qp` (fields and dependencies), `rpm2cpio`
(payload unchanged) and an `rpm -i --test` transaction against a private
database. They also check that only the intended header tags changed.

## Library

```go
import remeta "github.com/danudey/rpm-remeta"

pkg, f, err := remeta.OpenFile("foo-1.0-1.x86_64.rpm")
defer f.Close()
pkg.Set(remeta.FieldName, "foo-nightly")
pkg.SyncSelfProvides()
pkg.AddDependency(remeta.Requires, remeta.Dependency{Name: "bash"})

name, err := pkg.SafeFilename() // Filename() without the safety checks
out, _ := os.Create(name)
res, err := pkg.Write(ctx, out, remeta.WriteOptions{Signer: nil})
// res.SignatureRemoved / res.SignaturesReplaced / res.Signed / res.Modified
```

`Signer` is a one-method interface (`Sign([]byte) ([]byte, error)` returning a
binary OpenPGP detached signature), so you can plug in a KMS or HSM.
`OpenPGPSigner` (in-process key) and `GPGSigner` (shells out to `gpg`) are
included.

## License

Apache License 2.0. See [LICENSE](LICENSE).
