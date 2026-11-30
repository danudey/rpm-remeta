package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	remeta "github.com/danudey/rpm-remeta"
)

const fixture = "../../testdata/tiny-1.0-1.noarch.rpm"

// complete runs a completion request the way the shell scripts do and
// returns the output lines.
func complete(t *testing.T, cur string, args ...string) []string {
	t.Helper()
	t.Setenv(curEnv, cur)
	var out bytes.Buffer
	cmd := newCommand()
	cmd.Writer = &out
	argv := append([]string{"rpm-remeta"}, args...)
	argv = append(argv, "--generate-shell-completion")
	if err := cmd.Run(context.Background(), argv); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
}

func tokens(lines []string) []string {
	var out []string
	for _, l := range lines {
		l = strings.ReplaceAll(l, `\:`, "\x00")
		tok, _, _ := strings.Cut(l, ":")
		out = append(out, strings.ReplaceAll(tok, "\x00", ":"))
	}
	return out
}

func TestCompleteDependencies(t *testing.T) {
	got := tokens(complete(t, "", fixture, "--remove-conflicts"))
	want := []string{"*", "badthing", "oldtiny"}
	if !slices.Equal(got, want) {
		t.Errorf("conflicts: got %q, want %q", got, want)
	}

	// Single-dash flags and names containing ':' (escaped in the protocol).
	lines := complete(t, "", fixture, "-remove-requires")
	if !slices.Contains(lines, `perl(File\:\:Spec):unversioned`) {
		t.Errorf("perl(File::Spec) not escaped/described as expected: %q", lines)
	}
	if !slices.Contains(lines, "explicitdep:explicitdep >= 2") {
		t.Errorf("explicitdep missing: %q", lines)
	}
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.HasPrefix(l, "rpmlib(LargeFiles):") && strings.HasSuffix(l, "[auto]")
	}) {
		t.Errorf("rpmlib entry not marked [auto]: %q", lines)
	}

	// Input given after the flag being completed is not visible yet.
	if got := tokens(complete(t, "", "--remove-conflicts")); !slices.Equal(got, []string{"*"}) {
		t.Errorf("without input: %q", got)
	}
}

func TestCompleteFieldsAndPositionals(t *testing.T) {
	for _, tc := range []struct {
		cur  string
		args []string
		want []string
	}{
		{"", []string{fixture, "--name"}, []string{"tiny"}},
		{"", []string{fixture, "--version"}, []string{"1.0"}},
		{"", []string{fixture, "--description"}, []string{"!none"}},
		{"", []string{fixture, "--gpg-homedir"}, []string{"!dirs"}},
		{"", []string{fixture, "-o"}, []string{""}}, // files
		{"", nil, []string{"!rpm"}},
		{"", []string{fixture}, []string{"!none"}},
		{"", []string{fixture, "-f", "--epoch"}, []string{"none"}},
	} {
		if got := tokens(complete(t, tc.cur, tc.args...)); !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.args, got, tc.want)
		}
	}
	if got := tokens(complete(t, "", fixture, "--unset")); !slices.Contains(got, "buildhost") || slices.Contains(got, "vendor") {
		t.Errorf("--unset should list set optional fields only: %q", got)
	}
}

func TestCompleteFlagNames(t *testing.T) {
	got := tokens(complete(t, "--rem", fixture))
	if !slices.Contains(got, "--remove-conflicts") || slices.Contains(got, "--generate-shell-completion") {
		t.Errorf("flag names: %q", got)
	}
	if got := tokens(complete(t, "-rem", fixture)); !slices.Contains(got, "-remove-conflicts") {
		t.Errorf("single-dash flag names: %q", got)
	}
}

func TestCompletionScripts(t *testing.T) {
	for shell, marker := range map[string]string{
		"bash": "__rpm_remeta_complete", "zsh": "#compdef rpm-remeta", "fish": "__rpm_remeta_complete",
	} {
		var out bytes.Buffer
		cmd := newCommand()
		cmd.Writer = &out
		if err := cmd.Run(context.Background(), []string{"rpm-remeta", "completion", shell}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), marker) || !strings.Contains(out.String(), curEnv) {
			t.Errorf("%s script not ours:\n%.200s", shell, out.String())
		}
	}
}

func TestEditRun(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.rpm")
	cmd := newCommand()
	cmd.Writer = &bytes.Buffer{}
	err := cmd.Run(context.Background(), []string{
		"rpm-remeta", "-o", out,
		"-remove-conflicts", "*", "-add-conflicts", "newthing < 3",
		"-remove-requires", "*", "-name", "tinier", fixture,
	})
	if err != nil {
		t.Fatal(err)
	}
	pkg, f, err := remeta.OpenFile(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if pkg.Name() != "tinier" {
		t.Errorf("name = %q", pkg.Name())
	}
	var conflicts, requires []string
	for _, d := range pkg.Dependencies(remeta.Conflicts) {
		conflicts = append(conflicts, d.String())
	}
	for _, d := range pkg.Dependencies(remeta.Requires) {
		requires = append(requires, d.Name)
	}
	if !slices.Equal(conflicts, []string{"newthing < 3"}) {
		t.Errorf("conflicts = %q", conflicts)
	}
	if slices.Contains(requires, "explicitdep") || slices.Contains(requires, "perl(File::Spec)") ||
		!slices.Contains(requires, "rpmlib(PayloadIsZstd)") || !slices.Contains(requires, "config(tinier)") {
		t.Errorf("requires = %q", requires)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
}

// completeGeneric runs a completion request the way urfave/cli's own
// scripts (pwsh) do: no current-word variable.
func completeGeneric(t *testing.T, args ...string) []string {
	t.Helper()
	t.Setenv(curEnv, "")
	os.Unsetenv(curEnv)
	var out bytes.Buffer
	cmd := newCommand()
	cmd.Writer = &out
	if err := cmd.Run(context.Background(), append(append([]string{"rpm-remeta"}, args...), "--generate-shell-completion")); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
}

func TestCompleteGeneric(t *testing.T) {
	if got := tokens(completeGeneric(t, fixture, "--remove-conflicts")); !slices.Equal(got, []string{"*", "badthing", "oldtiny"}) {
		t.Errorf("value completion: %q", got)
	}
	// urfave/cli completes partial flag names from os.Args, so this case
	// needs the real binary.
	r := ok(t, ".", fixture, "--remove-con", "--generate-shell-completion")
	if !strings.HasPrefix(r.stdout, "--remove-conflicts:") {
		t.Errorf("flag-name completion: %q", r.stdout)
	}
	if got := completeGeneric(t, fixture); !slices.Equal(got, []string{""}) {
		t.Errorf("positional: %q", got)
	}
}

func TestCompleteMoreValues(t *testing.T) {
	// Without an input every optional field is offered; with one only the
	// set ones, and value flags have nothing to offer.
	if got := tokens(complete(t, "", "--unset")); !slices.Contains(got, "vendor") || !slices.Contains(got, "disturl") {
		t.Errorf("--unset without input: %q", got)
	}
	if got := tokens(complete(t, "", "--name")); !slices.Equal(got, []string{"!none"}) {
		t.Errorf("--name without input: %q", got)
	}
	if got := tokens(complete(t, "", fixture, "--vendor")); !slices.Equal(got, []string{"!none"}) {
		t.Errorf("unset field: %q", got)
	}
	if got := tokens(complete(t, "", fixture, "--add-requires")); !slices.Equal(got, []string{""}) {
		t.Errorf("--add-requires: %q", got)
	}
	// Current build time first, then "now".
	if got := complete(t, "", fixture, "--buildtime"); len(got) != 2 || !strings.Contains(got[0], ":current") || !strings.HasSuffix(got[1], ":now") {
		t.Errorf("--buildtime: %q", got)
	}
	if got := tokens(complete(t, "", fixture, "--unknown-flag")); !slices.Equal(got, []string{"!none"}) {
		t.Errorf("unknown flag: %q", got)
	}
}

func TestCompleteInputWithTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(home, "p.rpm"), b, 0o644)
	if got := tokens(complete(t, "", "~/p.rpm", "--remove-conflicts")); !slices.Contains(got, "badthing") {
		t.Errorf("~ input not found: %q", got)
	}
}

func TestCompleteGPGKeys(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not found")
	}
	home, err := os.MkdirTemp("", "remeta-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	if out, err := exec.Command("gpg", "--homedir", home, "--batch", "--import",
		"../../testdata/keys/rsa.sec.asc").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := complete(t, "", fixture, "--gpg-homedir", home, "--gpg-name")
	if len(got) != 1 || !strings.Contains(got[0], "rpm-remeta RSA test key") {
		t.Errorf("--gpg-name: %q", got)
	}
	// A broken gpg home yields nothing rather than an error.
	if got := tokens(complete(t, "", fixture, "--gpg-homedir", "/nonexistent", "--gpg-name")); !slices.Equal(got, []string{"!none"}) && !slices.Equal(got, []string{""}) {
		t.Errorf("bad homedir: %q", got)
	}
}
