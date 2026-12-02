package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	remeta "github.com/danudey/rpm-remeta"
)

// printable returns s unchanged if it is safe to print to a terminal, and
// quoted Go-style (control characters escaped) otherwise.
func printable(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) && r != '\t' {
			return strconv.Quote(s)
		}
	}
	return s
}

func sameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func parseTime(s string) (time.Time, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(n, 0), nil
	}
	return time.Parse(time.RFC3339, s)
}

func fieldByName(n string) (remeta.Field, bool) {
	for _, f := range remeta.Fields {
		if f.Name == n {
			return f, true
		}
	}
	return remeta.Field{}, false
}

func optionalFieldNames() string {
	var n []string
	for _, f := range remeta.Fields {
		if !f.Required {
			n = append(n, f.Name)
		}
	}
	return strings.Join(n, ", ")
}

func printTags(title string, h *remeta.Header) {
	fmt.Printf("%s:\n", title)
	for _, t := range h.Tags() {
		e := h.Get(t)
		var v string
		switch e.Type {
		case remeta.TypeString, remeta.TypeStringArray, remeta.TypeI18NString:
			v = fmt.Sprintf("%q", e.Strings())
		case remeta.TypeBin:
			v = fmt.Sprintf("<%d bytes>", len(e.Data))
		default:
			v = fmt.Sprint(e.Ints())
		}
		if len(v) > 100 {
			v = v[:97] + "..."
		}
		fmt.Printf("  %5d type=%d count=%-5d %s\n", t, e.Type, e.Count, v)
	}
}

func printPackage(p *remeta.Package) {
	fmt.Printf("%-13s %s\n", "nevra:", printable(p.NEVRA()))
	if e, ok := p.Epoch(); ok {
		fmt.Printf("%-13s %d\n", "epoch:", e)
	}
	for _, f := range remeta.Fields {
		v := p.Get(f)
		if v == "" {
			continue
		}
		lines := strings.Split(v, "\n")
		for i, l := range lines {
			lines[i] = printable(l)
		}
		v = strings.Join(lines, "\n    ")
		if len(lines) > 1 {
			v = "\n    " + v
		}
		fmt.Printf("%-13s %s\n", f.Name+":", v)
	}
	if t := p.BuildTime(); !t.IsZero() {
		fmt.Printf("%-13s %s\n", "buildtime:", t.UTC().Format(time.RFC3339))
	}
	fmt.Printf("%-13s %v\n", "signed:", p.Signed())
	for _, k := range remeta.DepKinds {
		ds := p.Dependencies(k)
		if len(ds) == 0 {
			continue
		}
		fmt.Printf("%s:\n", k)
		for _, d := range ds {
			fmt.Printf("    %s\n", printable(d.String()))
		}
	}
}
