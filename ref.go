package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Ref is kp://<database>/<entry>/<field>. Like op://, the database (vault)
// segment is required; entry may be a title or id. Titles containing "/"
// must be referenced by id.
type Ref struct{ DB, Entry, Field string }

func parseRef(s string) (Ref, error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, "kp://")
	if !ok {
		return Ref{}, fmt.Errorf("not a kp:// reference: %q", s)
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Ref{}, fmt.Errorf("reference must be kp://<database>/<entry>/<field>: %q", s)
	}
	return Ref{parts[0], parts[1], parts[2]}, nil
}

var injectRe = regexp.MustCompile(`\{\{\s*(kp://[^}\s]+)\s*\}\}`)

// refsIn lists the references used in a template.
func refsIn(tpl string) []string {
	var out []string
	for _, m := range injectRe.FindAllStringSubmatch(tpl, -1) {
		out = append(out, m[1])
	}
	return out
}

// inject replaces every {{ kp://… }} using resolve.
func inject(tpl string, resolve func(string) (string, error)) (string, error) {
	var firstErr error
	out := injectRe.ReplaceAllStringFunc(tpl, func(m string) string {
		v, err := resolve(injectRe.FindStringSubmatch(m)[1])
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return v
	})
	return out, firstErr
}
