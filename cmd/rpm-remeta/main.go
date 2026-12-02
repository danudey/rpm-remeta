// Command rpm-remeta edits the metadata of an existing RPM package (name,
// version, release, epoch, summary, dependencies, ...) without rebuilding it.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"

	remeta "github.com/danudey/rpm-remeta"
)

// Flag names that aren't derived from remeta.Fields / remeta.DepKinds.
const (
	flagOutput         = "output"
	flagInPlace        = "in-place"
	flagForce          = "force"
	flagShow           = "show"
	flagShowTags       = "show-tags"
	flagNoSync         = "no-sync-provides"
	flagEpoch          = "epoch"
	flagBuildTime      = "buildtime"
	flagDescFile       = "description-file"
	flagUnset          = "unset"
	flagSignKey        = "sign-key"
	flagPassFile       = "sign-passphrase-file"
	flagGPGName        = "gpg-name"
	flagGPGHomedir     = "gpg-homedir"
	categoryOutput     = "Output"
	categoryMetadata   = "Metadata"
	categoryDeps       = "Dependencies"
	categorySigning    = "Signing"
	categoryInspection = "Inspection"
)

// Overwritten at build time by -ldflags. The default is what a `go install`
// from source reports.
var version = "dev"

func main() {
	if err := newCommand().Run(context.Background(), os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "rpm-remeta: error:", err)
		os.Exit(1)
	}
}

func newCommand() *cli.Command {
	// --version sets the package's Version tag, so the tool's own version
	// needs a flag of its own.
	cli.VersionFlag = &cli.BoolFlag{Name: "print-version", Usage: "print the rpm-remeta version and exit"}

	flags := []cli.Flag{
		&cli.StringFlag{Name: flagOutput, Aliases: []string{"o"}, Category: categoryOutput, Usage: "output `FILE` (default: conventional NEVRA filename next to INPUT)"},
		&cli.BoolFlag{Name: flagInPlace, Category: categoryOutput, Usage: "replace INPUT (through a symlink: its target)"},
		&cli.BoolFlag{Name: flagForce, Aliases: []string{"f"}, Category: categoryOutput, Usage: "overwrite OUTPUT if it exists"},
		&cli.BoolFlag{Name: flagShow, Category: categoryInspection, Usage: "print the package metadata and exit"},
		&cli.BoolFlag{Name: flagShowTags, Category: categoryInspection, Usage: "print the raw signature and header tags and exit"},
		&cli.StringFlag{Name: flagEpoch, Category: categoryMetadata, Usage: `set epoch (integer, or "none" to remove)`},
		&cli.StringFlag{Name: flagBuildTime, Category: categoryMetadata, Usage: "set build time (unix seconds or RFC 3339)"},
		&cli.StringFlag{Name: flagDescFile, Category: categoryMetadata, Usage: "read the description from `FILE`"},
		&cli.StringSliceFlag{Name: flagUnset, Category: categoryMetadata, Usage: "remove an optional `FIELD` (repeatable): " + optionalFieldNames()},
		&cli.BoolFlag{Name: flagNoSync, Category: categoryDeps, Usage: "do not update the package's self-provides after a name/version change"},
		&cli.StringFlag{Name: flagSignKey, Category: categorySigning, Usage: "OpenPGP secret key `FILE` to re-sign with"},
		&cli.StringFlag{Name: flagPassFile, Category: categorySigning, Usage: "`FILE` holding the --sign-key passphrase (or set RPM_REMETA_PASSPHRASE)"},
		&cli.StringFlag{Name: flagGPGName, Category: categorySigning, Usage: "re-sign by running gpg with this `KEY` ID / user ID (uses gpg-agent)"},
		&cli.StringFlag{Name: flagGPGHomedir, Category: categorySigning, Usage: "gpg home `DIR` for --gpg-name"},
	}
	for _, f := range remeta.Fields {
		flags = append(flags, &cli.StringFlag{Name: f.Name, Category: categoryMetadata, Usage: "set " + f.Name})
	}
	for _, k := range remeta.DepKinds {
		flags = append(flags,
			&cli.StringSliceFlag{
				Name: "add-" + k.String(), Category: categoryDeps,
				Usage: "add a `DEP` to " + k.String() + " (repeatable)",
			},
			&cli.StringSliceFlag{
				Name: "remove-" + k.String(), Category: categoryDeps,
				Usage: "remove " + k.String() + " entries named `NAME` (repeatable; '*' removes all except ones rpmbuild generated)",
			},
		)
	}

	return &cli.Command{
		Name:      "rpm-remeta",
		Version:   version,
		Usage:     "edit the metadata of an RPM without rebuilding it",
		ArgsUsage: "INPUT.rpm",
		Description: `Rewrites the metadata of an RPM without rebuilding it. The payload is copied
unchanged. If the package is signed, editing it invalidates the signature:
the signature is removed (with a warning) unless a signing key is given.

Dependencies are written "NAME" or "NAME OP VERSION" (OP: < <= = >= >), or as
a rich dependency in parentheses, e.g. "(foo >= 2 if bar)". Values are checked
the way rpmbuild checks a spec file.
Edits are applied in a fixed order, not command-line order: fields, then
self-provides sync, then for each dependency kind all removals before all
additions. --remove-KIND '*' keeps dependencies rpmbuild generated itself
(rpmlib(), scriptlet interpreters, sonames, config(), self-provides); remove
those by name.

Output is written to a new file that is renamed into place, so a reader
never sees a partial package. The new file gets INPUT's permissions (minus
the umask); --in-place keeps the file's permissions and, where allowed, its
owner and group, follows a symlink to its target, but breaks hard links and
does not keep extended attributes or SELinux labels. Without -f an existing
file (or symlink) at the output path is never replaced.

Signing replaces existing signatures, except that signing an otherwise
unchanged rpm v6 package adds the new signature to the existing ones.

Shell completion (completes current values and dependencies from INPUT):
   bash: source <(rpm-remeta completion bash)
   zsh:  source <(rpm-remeta completion zsh)
   fish: rpm-remeta completion fish | source`,
		Flags:                           flags,
		HideHelpCommand:                 true,
		DisableSliceFlagSeparator:       true, // dependencies may contain commas
		EnableShellCompletion:           true,
		ShellComplete:                   shellComplete,
		ConfigureShellCompletionCommand: configureCompletionCommand,
		OnUsageError: func(_ context.Context, _ *cli.Command, err error, _ bool) error {
			return fmt.Errorf("%w (run with -h for usage)", err)
		},
		Action: action,
	}
}

func action(ctx context.Context, cmd *cli.Command) error {
	if cmd.NArg() != 1 {
		return errors.New("exactly one input RPM is required (run with -h for usage)")
	}
	input := cmd.Args().First()

	pkg, in, err := remeta.OpenFile(input)
	if err != nil {
		return err
	}
	defer in.Close()
	inInfo, err := in.Stat()
	if err != nil {
		return err
	}

	if cmd.Bool(flagShow) {
		printPackage(pkg)
		return nil
	}
	if cmd.Bool(flagShowTags) {
		printTags("signature", pkg.Signature)
		printTags("header", pkg.Header)
		return nil
	}

	if err := applyEdits(cmd, pkg); err != nil {
		return err
	}

	signer, err := makeSigner(cmd)
	if err != nil {
		return err
	}

	target, err := outputTarget(cmd, input, inInfo, pkg)
	if err != nil {
		return err
	}
	if !pkg.Modified() && signer == nil {
		fmt.Fprintln(os.Stderr, "rpm-remeta: warning: no changes requested; output is identical to input")
	}

	res, err := writeAtomic(ctx, target, pkg, remeta.WriteOptions{Signer: signer})
	if err != nil {
		return err
	}
	if res.SignatureRemoved {
		fmt.Fprintln(os.Stderr, "rpm-remeta: WARNING: the input package was signed; the signature is no longer valid and has been REMOVED. Use --sign-key or --gpg-name to re-sign.")
	}
	switch {
	case res.SignaturesReplaced && res.Modified:
		fmt.Fprintln(os.Stderr, "rpm-remeta: warning: the edit invalidated the package's signature(s) by other keys; only the new signature remains")
	case res.SignaturesReplaced:
		fmt.Fprintln(os.Stderr, "rpm-remeta: warning: the package's existing signature(s) by other keys were replaced by the new signature (an rpm v4 package holds one signature)")
	}
	if res.Signed && pkg.FormatVersion() < 6 && isEdDSA(res.SignatureAlgorithm) {
		fmt.Fprintf(os.Stderr, "rpm-remeta: warning: signed an rpm v4 package with an %s key; rpm < 4.16 (e.g. EL8) cannot verify EdDSA signatures and will refuse to install this package\n", res.SignatureAlgorithm)
	}
	status := ""
	if res.Signed {
		status = " (signed)"
	}
	fmt.Printf("wrote %s: %s%s\n", printable(target.path), printable(pkg.NEVRA()), status)
	return nil
}

func isEdDSA(algo string) bool { return algo == "EdDSA" || algo == "Ed25519" || algo == "Ed448" }

// maxEpoch is the largest epoch rpm handles: it compares epochs as signed
// 32-bit integers.
const maxEpoch = math.MaxInt32

// applyEdits applies every requested change, in a fixed order.
func applyEdits(cmd *cli.Command, pkg *remeta.Package) error {
	// The epoch goes first so that a new sourcerpm's SOURCENEVR (rpm v6)
	// picks it up.
	if cmd.IsSet(flagEpoch) {
		if e := cmd.String(flagEpoch); e == "none" || e == "" {
			pkg.ClearEpoch()
		} else {
			n, err := strconv.ParseUint(e, 10, 32)
			if err != nil {
				return fmt.Errorf("--epoch: %w", err)
			}
			if n > maxEpoch {
				return fmt.Errorf("--epoch: %d is out of range (at most %d)", n, maxEpoch)
			}
			pkg.SetEpoch(uint32(n))
		}
	}
	for _, f := range remeta.Fields {
		if cmd.IsSet(f.Name) {
			if err := pkg.Set(f, cmd.String(f.Name)); err != nil {
				return err
			}
		}
	}
	if p := cmd.String(flagDescFile); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		desc := strings.ReplaceAll(string(b), "\r\n", "\n")
		if err := pkg.Set(remeta.FieldDescription, strings.TrimRight(desc, "\n")); err != nil {
			return err
		}
	}
	for _, name := range cmd.StringSlice(flagUnset) {
		f, ok := fieldByName(name)
		if !ok {
			return fmt.Errorf("--unset: unknown field %q", name)
		}
		if err := pkg.Unset(f); err != nil {
			return err
		}
	}
	if cmd.IsSet(flagBuildTime) {
		t, err := parseTime(cmd.String(flagBuildTime))
		if err != nil {
			return fmt.Errorf("--buildtime: %w", err)
		}
		if err := pkg.SetBuildTime(t); err != nil {
			return err
		}
	}

	// Self-provides follow the old identity before user dependency edits,
	// so explicit --add/--remove-provides always win.
	if !cmd.Bool(flagNoSync) {
		if _, err := pkg.SyncSelfProvides(); err != nil {
			return err
		}
	}

	for _, k := range remeta.DepKinds {
		for _, name := range cmd.StringSlice("remove-" + k.String()) {
			if name == "*" {
				_, kept, err := pkg.ClearDependencies(k)
				if err != nil {
					return err
				}
				if kept > 0 {
					fmt.Fprintf(os.Stderr, "rpm-remeta: note: kept %d automatically generated %s (rpmlib, interpreters, sonames, self-provides); remove them by name if needed\n", kept, k)
				}
				continue
			}
			n, err := pkg.RemoveDependency(k, name)
			if err != nil {
				return err
			}
			if n == 0 {
				fmt.Fprintf(os.Stderr, "rpm-remeta: warning: no %s entry named %q\n", k, name)
			}
		}
		for _, s := range cmd.StringSlice("add-" + k.String()) {
			dep, err := remeta.ParseDependency(s)
			if err != nil {
				return fmt.Errorf("--add-%s: %w", k, err)
			}
			if err := pkg.AddDependency(k, dep); err != nil {
				return err
			}
		}
	}
	return nil
}

func makeSigner(cmd *cli.Command) (remeta.Signer, error) {
	keyFile, gpgName := cmd.String(flagSignKey), cmd.String(flagGPGName)
	switch {
	case cmd.IsSet(flagPassFile) && keyFile == "":
		return nil, errors.New("--sign-passphrase-file needs --sign-key")
	case cmd.IsSet(flagGPGHomedir) && gpgName == "":
		return nil, errors.New("--gpg-homedir needs --gpg-name")
	case keyFile != "" && gpgName != "":
		return nil, errors.New("--sign-key and --gpg-name are mutually exclusive")
	case keyFile != "":
		pass := []byte(os.Getenv("RPM_REMETA_PASSPHRASE"))
		if p := cmd.String(flagPassFile); p != "" {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			pass = []byte(strings.TrimRight(string(b), "\r\n"))
		}
		kf, err := os.Open(keyFile)
		if err != nil {
			return nil, err
		}
		defer kf.Close()
		return remeta.LoadOpenPGPSigner(kf, pass)
	case gpgName != "":
		return &remeta.GPGSigner{KeyID: gpgName, Homedir: cmd.String(flagGPGHomedir)}, nil
	}
	return nil, nil
}

// outputTarget decides where and how the output is written.
func outputTarget(cmd *cli.Command, input string, inInfo fs.FileInfo, pkg *remeta.Package) (target, error) {
	out, inPlace, force := cmd.String(flagOutput), cmd.Bool(flagInPlace), cmd.Bool(flagForce)
	t := target{uid: -1, gid: -1}
	switch {
	case inPlace && out != "":
		return t, errors.New("-o and --in-place are mutually exclusive")
	case inPlace:
		// Replace the file, not a symlink pointing to it.
		resolved, err := filepath.EvalSymlinks(input)
		if err != nil {
			return t, err
		}
		out = resolved
	case out == "":
		name, err := pkg.SafeFilename()
		if err == nil && (filepath.Base(name) != name || name == "." || name == "..") {
			err = fmt.Errorf("%q is not a plain file name", name)
		}
		if err != nil {
			return t, fmt.Errorf("cannot name the output after the package: %w; use -o", err)
		}
		out = filepath.Join(filepath.Dir(input), name)
	}
	same := sameFile(input, out)
	if same && !inPlace {
		return t, fmt.Errorf("output %s would overwrite the input; use -o or --in-place", printable(out))
	}
	if !same && !force {
		// Lstat: a symlink, even a dangling one, counts as existing.
		if _, err := os.Lstat(out); err == nil {
			return t, fmt.Errorf("%s exists; use -f to overwrite", printable(out))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return t, err
		}
	}
	t.path = out
	t.replace = inPlace || force
	if inPlace {
		// Keep the file's permissions and, where allowed, its owner.
		t.mode = inInfo.Mode().Perm()
		t.uid, t.gid = fileOwner(inInfo)
	} else {
		// Never more permissive than the input, and respect the umask.
		t.mode = inInfo.Mode().Perm() & 0o666 &^ umask()
	}
	return t, nil
}
