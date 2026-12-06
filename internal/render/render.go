// Package render builds the files the stack reads its secrets from:
// secrets.env (one NAME=value line per secret the services use, NAME=
// when it isn't set) and the
// per-item file (one line per mailbox token, for intake's env_file).
// Values a deploy alone uses (a one-time auth key) are left out.
package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/scheff-of-staff/scheff-secrets/internal/catalog"
	"github.com/scheff-of-staff/scheff-secrets/internal/store"
)

const header = "# Written by scheff-secrets render; don't edit by hand.\n# Change a value with the make secrets targets, then render again.\n"

// Result is what Build produced.
type Result struct {
	Env     []byte   // secrets.env
	Many    []byte   // per-item file (empty when there are no items)
	Count   int      // values written to Env
	Empty   int      // names written to Env without a value (not set)
	Items   int      // values written to Many
	Missing []string // required ("always") secrets with no value
}

// Build renders the files from a catalog and a decrypted store.
func Build(cat *catalog.Catalog, doc *store.Doc) (Result, error) {
	var res Result
	var env, many []string
	for _, e := range cat.Secrets {
		if !e.InEnv() {
			continue
		}
		if e.Many() {
			for _, name := range doc.Names() {
				if cat.Owns(e, name) {
					line, err := line(name, doc.Values[name].V)
					if err != nil {
						return Result{}, err
					}
					many = append(many, line)
				}
			}
			continue
		}
		v, ok := doc.Values[e.Name]
		if !ok || v.V == "" {
			// Written empty, as in the .env this replaces: compose warns
			// about every unset variable on every command.
			env = append(env, e.Name+"=\n")
			res.Empty++
			if e.Required == "always" {
				res.Missing = append(res.Missing, e.Name)
			}
			continue
		}
		l, err := line(e.Name, v.V)
		if err != nil {
			return Result{}, err
		}
		env = append(env, l)
	}
	sort.Strings(env)
	sort.Strings(many)
	res.Env = []byte(header + strings.Join(env, ""))
	res.Count = len(env) - res.Empty
	if len(many) > 0 {
		res.Many = []byte(header + strings.Join(many, ""))
		res.Items = len(many)
	}
	return res, nil
}

func line(name, value string) (string, error) {
	if err := store.CheckValue(value); err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return name + "=" + value + "\n", nil
}
