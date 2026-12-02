package remeta

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Characters rpmbuild accepts in identifiers besides ASCII letters and
// digits (build/parsePreamble.c: ALLOWED_CHARS_NAME, ALLOWED_CHARS_VERREL and
// ALLOWED_CHARS_EVR). '%', '{' and '}' are there for unexpanded macros.
const (
	allowedNameChars   = ".-_+%{}"
	allowedVerRelChars = "._+%{}~^"
	allowedEVRChars    = allowedVerRelChars + "-:"
)

func isASCIIAlnum(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// isControl reports C0 and C1 control characters and DEL.
func isControl(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) }

// charCheck mirrors rpmbuild's rpmCharCheck: every character must be an
// ASCII letter or digit or appear in allowed, and ".." is not allowed.
func charCheck(what, v, allowed string) error {
	for _, r := range v {
		switch {
		case isASCIIAlnum(r) || strings.ContainsRune(allowed, r):
		case unicode.IsSpace(r):
			return fmt.Errorf("%s %q contains whitespace", what, v)
		case r == '-' || r == ':':
			return fmt.Errorf("%s %q must not contain '%c'", what, v, r)
		default:
			return fmt.Errorf("%s %q: illegal character %q (allowed: letters, digits and %q)", what, v, r, allowed)
		}
	}
	if strings.Contains(v, "..") {
		return fmt.Errorf("%s %q: illegal sequence \"..\"", what, v)
	}
	return nil
}

// validateName checks a package name the way rpmbuild does: ASCII letters,
// digits and "._+-%{}", starting with a letter, digit or '_'.
func validateName(v string) error {
	if v == "" {
		return errors.New("name must not be empty")
	}
	if err := charCheck("name", v, allowedNameChars); err != nil {
		return err
	}
	if c := rune(v[0]); !isASCIIAlnum(c) && c != '_' {
		return fmt.Errorf("name %q must start with a letter, digit or '_'", v)
	}
	return nil
}

// validateVerRel checks a version or release: ASCII letters, digits and
// "._+%{}~^" (in particular no '-' or ':').
func validateVerRel(what, v string) error {
	if v == "" {
		return fmt.Errorf("%s must not be empty", what)
	}
	return charCheck(what, v, allowedVerRelChars)
}

// validateText rejects control characters in a free-text field. Tabs are
// always allowed, newlines only where multiLine is set.
func validateText(what, v string, multiLine bool) error {
	for _, r := range v {
		if r == '\t' || (r == '\n' && multiLine) || !isControl(r) {
			continue
		}
		return fmt.Errorf("%s %q contains control character %q", what, v, r)
	}
	return nil
}

// validateEVR checks a dependency version ("[epoch:]version[-release]") the
// way rpmbuild does for spec file dependencies.
func validateEVR(v string) error {
	if err := charCheck("version", v, allowedEVRChars); err != nil {
		return err
	}
	for _, sep := range []string{"-", ":"} {
		if strings.Count(v, sep) > 1 {
			return fmt.Errorf("invalid version %q (double separator '%s')", v, sep)
		}
	}
	if e, _, ok := strings.Cut(v, ":"); ok {
		if e == "" || strings.Trim(e, "0123456789") != "" {
			return fmt.Errorf("invalid version %q (epoch must be an unsigned integer)", v)
		}
	}
	return nil
}

// validateDepName checks the name of a simple (non-rich) dependency.
func validateDepName(n string) error {
	if n == "" {
		return errors.New("empty dependency name")
	}
	if c := rune(n[0]); !isASCIIAlnum(c) && c != '_' && c != '/' {
		return fmt.Errorf("dependency %q: names must begin with a letter, digit, '_' or '/'", n)
	}
	depth := 0
	for _, r := range n {
		switch {
		case isControl(r):
			return fmt.Errorf("dependency %q contains control character %q", n, r)
		case unicode.IsSpace(r):
			return fmt.Errorf("dependency %q contains whitespace", n)
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("dependency %q has unbalanced parentheses", n)
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("dependency %q has unbalanced parentheses", n)
	}
	return nil
}

// validateDependency checks a dependency about to be added to a package.
func validateDependency(kind DepKind, d Dependency) error {
	if isRich(d.Name) {
		if kind == Provides || kind == Obsoletes {
			return fmt.Errorf("%s: rich (boolean) dependencies are not allowed here: %q", kind, d.Name)
		}
		if d.Flags&SenseMask != 0 || d.Version != "" {
			return fmt.Errorf("rich dependency %q cannot have a version", d.Name)
		}
		return parseRich(d.Name)
	}
	if err := validateDepName(d.Name); err != nil {
		return err
	}
	if d.Version == "" {
		return nil
	}
	if d.Flags&SenseMask == 0 {
		return fmt.Errorf("dependency %q has a version but no comparison", d.Name)
	}
	return validateEVR(d.Version)
}
