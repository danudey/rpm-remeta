package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	remeta "github.com/danudey/rpm-remeta"
)

// Completion protocol
//
// The shell scripts below call
//
//	RPM_REMETA_COMPLETE_CUR=<word under cursor> rpm-remeta <words before cursor> --generate-shell-completion
//
// (urfave/cli's mechanism, plus the env var so that "--name<TAB>" and
// "--name <TAB>" can be told apart). Each output line is a candidate,
// "TOKEN" or "TOKEN:DESCRIPTION", with ':' in TOKEN escaped as "\:". Instead
// of candidates the first line may be a directive:
//
//	(no output)  complete file names
//	!rpm         complete *.rpm files (and directories)
//	!dirs        complete directories
//	!none        offer nothing
const curEnv = "RPM_REMETA_COMPLETE_CUR"

//go:embed completions/rpm-remeta.bash
var bashScript string

//go:embed completions/rpm-remeta.zsh
var zshScript string

//go:embed completions/rpm-remeta.fish
var fishScript string

// configureCompletionCommand swaps urfave/cli's bash, zsh and fish scripts
// for ones that quote dependency names (which contain ( ) : and spaces)
// correctly. Other shells keep the urfave/cli script.
func configureCompletionCommand(c *cli.Command) {
	c.Usage = "print a shell completion script (bash, zsh, fish, pwsh)"
	scripts := map[string]string{"bash": bashScript, "zsh": zshScript, "fish": fishScript}
	// urfave/cli implements each shell as a subcommand of "completion".
	for _, sub := range c.Commands {
		if s, ok := scripts[sub.Name]; ok {
			sub.Action = func(_ context.Context, cmd *cli.Command) error {
				_, err := io.WriteString(cmd.Root().Writer, s)
				return err
			}
		}
	}
}

// shellComplete prints completion candidates for the word under the cursor.
func shellComplete(ctx context.Context, cmd *cli.Command) {
	w := cmd.Root().Writer
	args := cmd.Args().Slice()
	cur, haveCur := os.LookupEnv(curEnv)

	if !haveCur {
		// Called by a generic urfave/cli script (e.g. pwsh): it appends the
		// current word only when it starts with '-', so a trailing flag is
		// ambiguous. Treat an exact value-taking flag as "complete its value".
		if n := len(args); n > 0 && strings.HasPrefix(args[n-1], "-") {
			if f := lookupFlag(cmd, args[n-1]); f != nil && takesValue(f) {
				completeFlagValue(ctx, w, cmd, f.Names()[0], args[:n-1])
				return
			}
			cli.DefaultCompleteWithFlags(ctx, cmd)
			return
		}
		return
	}

	// Completing a flag name.
	if strings.HasPrefix(cur, "-") {
		completeFlagNames(w, cmd, cur)
		return
	}
	// Completing the value of the preceding flag.
	if n := len(args); n > 0 && strings.HasPrefix(args[n-1], "-") {
		if f := lookupFlag(cmd, args[n-1]); f != nil && takesValue(f) {
			completeFlagValue(ctx, w, cmd, f.Names()[0], args[:n-1])
			return
		}
	}
	// Completing a positional argument: the input RPM, if not given yet.
	if findInput(args) == "" {
		fmt.Fprintln(w, "!rpm")
		return
	}
	fmt.Fprintln(w, "!none")
}

func lookupFlag(cmd *cli.Command, arg string) cli.Flag {
	name := strings.TrimLeft(arg, "-")
	if name == "" || strings.Contains(name, "=") {
		return nil
	}
	for _, f := range cmd.Flags {
		if slices.Contains(f.Names(), name) {
			return f
		}
	}
	return nil
}

func takesValue(f cli.Flag) bool {
	d, ok := f.(cli.DocGenerationFlag)
	return ok && d.TakesValue()
}

func completeFlagNames(w io.Writer, cmd *cli.Command, cur string) {
	// Mirror the user's dash style: urfave/cli accepts -name and --name.
	single := !strings.HasPrefix(cur, "--")
	for _, f := range cmd.Flags {
		if f.Names()[0] == "generate-shell-completion" {
			continue
		}
		usage := ""
		if u, ok := f.(cli.DocGenerationFlag); ok {
			usage = strings.ReplaceAll(u.GetUsage(), "`", "") // drop placeholder markers
		}
		for _, n := range f.Names() {
			prefix := "--"
			if len(n) == 1 || single {
				prefix = "-"
			}
			candidate(w, prefix+n, usage)
		}
	}
}

// completeFlagValue completes the value of flag name. before holds the
// positional words preceding the flag, which include the input RPM if the
// user has typed it already.
func completeFlagValue(ctx context.Context, w io.Writer, cmd *cli.Command, name string, before []string) {
	switch name {
	case flagOutput, flagDescFile, flagSignKey, flagPassFile:
		return // files
	case flagGPGHomedir:
		fmt.Fprintln(w, "!dirs")
		return
	case flagGPGName:
		completeGPGKeys(ctx, w, cmd.String(flagGPGHomedir))
		return
	}

	var pkg *remeta.Package
	if input := findInput(before); input != "" {
		if p, f, err := remeta.OpenFile(input); err == nil {
			defer f.Close()
			pkg = p
		}
	}

	switch {
	case name == flagUnset:
		for _, f := range remeta.Fields {
			if f.Required {
				continue
			}
			if pkg == nil {
				candidate(w, f.Name, "")
			} else if v := pkg.Get(f); v != "" {
				candidate(w, f.Name, "currently "+v)
			}
		}
	case name == flagEpoch:
		if pkg != nil {
			if e, ok := pkg.Epoch(); ok {
				candidate(w, strconv.FormatUint(uint64(e), 10), "current epoch")
			}
		}
		candidate(w, "none", "remove the epoch")
	case name == flagBuildTime:
		if pkg != nil && !pkg.BuildTime().IsZero() {
			t := pkg.BuildTime()
			candidate(w, strconv.FormatInt(t.Unix(), 10), "current: "+t.UTC().Format(time.RFC3339))
		}
		candidate(w, strconv.FormatInt(time.Now().Unix(), 10), "now")
	case strings.HasPrefix(name, "remove-"):
		k, ok := depKind(strings.TrimPrefix(name, "remove-"))
		if !ok {
			break
		}
		candidate(w, "*", "all "+k.String()+" except ones rpmbuild generated")
		if pkg == nil {
			break
		}
		// One candidate per name; describe every entry with that name.
		var names []string
		descs := map[string][]string{}
		for _, d := range pkg.Dependencies(k) {
			if _, seen := descs[d.Name]; !seen {
				names = append(names, d.Name)
			}
			s := d.String()
			if s == d.Name {
				s = "unversioned"
			}
			if pkg.IsAutomatic(k, d) {
				s += " [auto]"
			}
			if !slices.Contains(descs[d.Name], s) {
				descs[d.Name] = append(descs[d.Name], s)
			}
		}
		for _, n := range names {
			candidate(w, n, strings.Join(descs[n], ", "))
		}
	case strings.HasPrefix(name, "add-"):
		// Free-form; file names are plausible file dependencies.
		return
	default:
		f, ok := fieldByName(name)
		if !ok || f == remeta.FieldDescription {
			fmt.Fprintln(w, "!none")
			return
		}
		if pkg != nil {
			if v := pkg.Get(f); v != "" {
				candidate(w, v, "current "+f.Name)
				return
			}
		}
		fmt.Fprintln(w, "!none")
	}
}

func depKind(s string) (remeta.DepKind, bool) {
	for _, k := range remeta.DepKinds {
		if k.String() == s {
			return k, true
		}
	}
	return 0, false
}

// findInput returns the first positional word naming an existing file.
func findInput(words []string) string {
	for _, a := range words {
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := expandHome(a)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// completeGPGKeys lists secret keys known to gpg.
func completeGPGKeys(ctx context.Context, w io.Writer, homedir string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	args := []string{"--batch", "--with-colons", "--list-secret-keys"}
	if homedir != "" {
		args = append([]string{"--homedir", expandHome(homedir)}, args...)
	}
	out, err := exec.CommandContext(ctx, "gpg", args...).Output()
	if err != nil {
		fmt.Fprintln(w, "!none")
		return
	}
	var keyID string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		switch {
		case len(f) > 4 && f[0] == "sec":
			keyID = f[4]
		case len(f) > 9 && f[0] == "uid" && keyID != "":
			candidate(w, keyID, f[9])
			keyID = "" // first uid only
		}
	}
}

func candidate(w io.Writer, token, desc string) {
	token = strings.ReplaceAll(token, ":", `\:`)
	token = strings.ReplaceAll(token, "\n", " ")
	desc = strings.Join(strings.Fields(desc), " ")
	if desc == "" {
		fmt.Fprintln(w, token)
		return
	}
	fmt.Fprintf(w, "%s:%s\n", token, desc)
}
