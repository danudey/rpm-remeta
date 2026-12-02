package remeta

import (
	"fmt"
	"strings"
)

// Rich (boolean) dependencies, e.g. "(foo >= 2 if bar)", are stored the
// way rpmbuild stores them: the whole expression as the name, no flags, no
// version. Packages using them need rpmlib(RichDependencies).

// isRich reports whether a dependency name is a rich dependency.
func isRich(name string) bool { return strings.HasPrefix(name, "(") }

// richOps are the boolean operators rpm understands.
var richOps = map[string]bool{
	"and": true, "or": true, opIf: true, opUnless: true, opElse: true, "with": true, opWithout: true,
}

const (
	opIf      = "if"
	opUnless  = "unless"
	opElse    = "else"
	opWithout = "without"
)

// parseRich checks the syntax of a rich dependency the way rpm's
// rpmrichParse does.
func parseRich(s string) error {
	p := &richParser{s: s}
	err := p.expr()
	if err == nil {
		p.space()
		if p.i < len(p.s) {
			err = fmt.Errorf("unexpected %q after the closing parenthesis", p.s[p.i:])
		}
	}
	if err != nil {
		return fmt.Errorf("rich dependency %q: %w", s, err)
	}
	return nil
}

type richParser struct {
	s string
	i int
}

func (p *richParser) space() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *richParser) expr() error {
	p.space()
	if p.i >= len(p.s) || p.s[p.i] != '(' {
		return fmt.Errorf("expected '(' at offset %d", p.i)
	}
	p.i++
	if err := p.operand(); err != nil {
		return err
	}
	var first string
	nops := 0
	for {
		p.space()
		if p.i >= len(p.s) {
			return fmt.Errorf("missing ')'")
		}
		if p.s[p.i] == ')' {
			p.i++
			return nil
		}
		op := p.word()
		if !richOps[op] {
			return fmt.Errorf("unknown operator %q", op)
		}
		nops++
		switch {
		case nops == 1 && op == opElse:
			return fmt.Errorf("'else' without 'if' or 'unless'")
		case nops == 1:
			first = op
		case op == opElse && nops == 2 && (first == opIf || first == opUnless):
		case op != first || op == opIf || op == opUnless || op == opElse || op == opWithout:
			return fmt.Errorf("cannot chain %q after %q; add parentheses", op, first)
		}
		if err := p.operand(); err != nil {
			return fmt.Errorf("missing or bad argument to %q: %w", op, err)
		}
	}
}

// word reads up to the next whitespace or parenthesis.
func (p *richParser) word() string {
	start := p.i
	for p.i < len(p.s) && !strings.ContainsRune(" \t()", rune(p.s[p.i])) {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *richParser) operand() error {
	p.space()
	if p.i >= len(p.s) || p.s[p.i] == ')' {
		return fmt.Errorf("missing argument")
	}
	if p.s[p.i] == '(' {
		return p.expr()
	}
	// A simple dependency: NAME [OP EVR]. NAME may contain balanced
	// parentheses (perl(Foo::Bar)).
	start, depth := p.i, 0
	for ; p.i < len(p.s); p.i++ {
		c := p.s[p.i]
		if depth == 0 && (c == ')' || c == ' ' || c == '\t') {
			break
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	name := p.s[start:p.i]
	if richOps[name] {
		return fmt.Errorf("missing argument before %q", name)
	}
	if err := validateDepName(name); err != nil {
		return err
	}
	save := p.i
	p.space()
	if p.i >= len(p.s) || !strings.ContainsRune("<>=", rune(p.s[p.i])) {
		p.i = save
		return nil
	}
	opStart := p.i
	for p.i < len(p.s) && strings.ContainsRune("<>=", rune(p.s[p.i])) {
		p.i++
	}
	if _, err := parseOp(p.s[opStart:p.i]); err != nil {
		return err
	}
	p.space()
	evr := p.word()
	if evr == "" {
		return fmt.Errorf("%s: missing version", name)
	}
	return validateEVR(evr)
}

// parseOp converts a comparison operator to sense flags.
func parseOp(op string) (DepFlags, error) {
	switch op {
	case "<":
		return SenseLess, nil
	case "<=", "=<":
		return SenseLess | SenseEqual, nil
	case "=", "==":
		return SenseEqual, nil
	case ">=", "=>":
		return SenseGreater | SenseEqual, nil
	case ">":
		return SenseGreater, nil
	}
	return 0, fmt.Errorf("unknown operator %q", op)
}
