// Package catalog reads the secrets catalog: the JSON form of
// scheff-of-staff's config/secrets.toml, produced by its
// scripts/secrets_catalog.py. The catalog names every secret, how it's
// made and who uses it; it never holds a value.
package catalog

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Entry is one secret. Name is the environment name the services see;
// a "*" in it stands for one value per item (INTAKE_*_REFRESH_TOKEN).
type Entry struct {
	Name      string   `json:"name"`
	Vault     string   `json:"vault"`
	Kind      string   `json:"kind"`     // generated | entered | consent
	UsedBy    []string `json:"used_by"`  // compose services, "host", "deploy"
	Required  string   `json:"required"` // always | "profile NAME" | optional
	Rotate    string   `json:"rotate"`
	MinLength int      `json:"min_length"`
	Unused    string   `json:"unused"`

	pattern *regexp.Regexp
}

// Catalog is the whole list, plus names retired from it.
type Catalog struct {
	Secrets []*Entry `json:"secrets"`
	Retired []string `json:"retired"`
}

var nameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*(\*[A-Z0-9_]*)?$`)

// Parse reads and checks a catalog.
func Parse(r io.Reader) (*Catalog, error) {
	var c Catalog
	dec := json.NewDecoder(io.LimitReader(r, 1<<20))
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	if len(c.Secrets) == 0 {
		return nil, fmt.Errorf("catalog: no secrets")
	}
	seen := map[string]bool{}
	for _, e := range c.Secrets {
		switch {
		case !nameRe.MatchString(e.Name):
			return nil, fmt.Errorf("catalog: %q isn't an environment-style name", e.Name)
		case seen[e.Name]:
			return nil, fmt.Errorf("catalog: %s is listed twice", e.Name)
		}
		seen[e.Name] = true
		switch e.Kind {
		case "generated", "entered", "consent":
		default:
			return nil, fmt.Errorf("catalog: %s: unknown kind %q", e.Name, e.Kind)
		}
		if e.Many() {
			head, tail, _ := strings.Cut(e.Name, "*")
			e.pattern = regexp.MustCompile("^" + regexp.QuoteMeta(head) + "[A-Z0-9_]+" + regexp.QuoteMeta(tail) + "$")
		}
	}
	return &c, nil
}

// Many reports whether the entry stands for one value per item.
func (e *Entry) Many() bool { return strings.Contains(e.Name, "*") }

// Matches reports whether name is this entry (or one of its items).
func (e *Entry) Matches(name string) bool {
	if e.Many() {
		return e.pattern.MatchString(name)
	}
	return name == e.Name
}

// InEnv reports whether the value is rendered for the stack: anything
// except values only the deploy itself uses (a one-time auth key).
func (e *Entry) InEnv() bool {
	for _, u := range e.UsedBy {
		if u != "deploy" {
			return true
		}
	}
	return false
}

// Generated reports whether the value is a random token this command
// may create.
func (e *Entry) Generated() bool { return e.Kind == "generated" }

// Lookup finds the entry for a stored name: an exact name first, then
// a per-item pattern.
func (c *Catalog) Lookup(name string) (*Entry, bool) {
	for _, e := range c.Secrets {
		if !e.Many() && e.Name == name {
			return e, true
		}
	}
	for _, e := range c.Secrets {
		if e.Many() && e.Matches(name) {
			return e, true
		}
	}
	return nil, false
}

// Owns reports whether a stored name belongs to entry e. A name that is
// its own entry belongs to that entry even when it also fits a per-item
// pattern (the main mailbox's token and the extra mailboxes' pattern).
func (c *Catalog) Owns(e *Entry, name string) bool {
	got, ok := c.Lookup(name)
	return ok && got == e
}

// IsRetired reports whether name was removed from the catalog on purpose.
func (c *Catalog) IsRetired(name string) bool {
	for _, r := range c.Retired {
		if r == name {
			return true
		}
	}
	return false
}
