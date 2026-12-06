package catalog

import (
	"strings"
	"testing"
)

const fixture = `{"secrets": [
  {"name": "LITELLM_MASTER_KEY", "vault": "vault_litellm_master_key", "kind": "generated", "used_by": ["litellm", "n8n"], "required": "always", "min_length": 16},
  {"name": "OPENAI_API_KEY", "vault": "vault_openai_api_key", "kind": "entered", "used_by": ["litellm"], "required": "optional"},
  {"name": "INTAKE_*_REFRESH_TOKEN", "vault": "vault_intake_source_tokens", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"},
  {"name": "TAILSCALE_AUTHKEY", "vault": "vault_tailscale_authkey", "kind": "entered", "used_by": ["deploy"], "required": "optional"}
], "retired": ["OLD_TOKEN"]}`

func TestParseAndLookup(t *testing.T) {
	c, err := Parse(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := c.Lookup("LITELLM_MASTER_KEY"); !ok || !e.Generated() || !e.InEnv() {
		t.Errorf("master key: %+v %v", e, ok)
	}
	if e, ok := c.Lookup("INTAKE_SIDE_REFRESH_TOKEN"); !ok || !e.Many() {
		t.Errorf("per-mailbox token not matched: %v", ok)
	}
	for _, n := range []string{"INTAKE__REFRESH_TOKEN", "INTAKE_side_REFRESH_TOKEN", "NOPE"} {
		if _, ok := c.Lookup(n); ok {
			t.Errorf("%s matched", n)
		}
	}
	if e, _ := c.Lookup("TAILSCALE_AUTHKEY"); e.InEnv() {
		t.Error("a deploy-only key would be rendered")
	}
	if !c.IsRetired("OLD_TOKEN") || c.IsRetired("LITELLM_MASTER_KEY") {
		t.Error("retired names wrong")
	}
}

func TestParseRefusesBadCatalogs(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":  `nope`,
		"empty":     `{"secrets": []}`,
		"bad name":  `{"secrets": [{"name": "lower_case", "kind": "generated"}]}`,
		"two stars": `{"secrets": [{"name": "A_*_*_B", "kind": "generated"}]}`,
		"duplicate": `{"secrets": [{"name": "A", "kind": "generated"}, {"name": "A", "kind": "generated"}]}`,
		"bad kind":  `{"secrets": [{"name": "A", "kind": "typed"}]}`,
	} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A name that's its own entry is never also an item of a pattern it
// happens to fit (the main mailbox's token against the extra mailboxes').
func TestOwnsLeavesExactNamesToTheirEntry(t *testing.T) {
	c, err := Parse(strings.NewReader(strings.Replace(fixture, `"secrets": [`,
		`"secrets": [{"name": "INTAKE_GMAIL_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	main, _ := c.Lookup("INTAKE_GMAIL_REFRESH_TOKEN")
	items, _ := c.Lookup("INTAKE_SIDE_REFRESH_TOKEN")
	if main.Many() || !items.Many() {
		t.Fatalf("lookup: %s %s", main.Name, items.Name)
	}
	if c.Owns(items, "INTAKE_GMAIL_REFRESH_TOKEN") {
		t.Error("the pattern claims the exact name")
	}
	if !c.Owns(main, "INTAKE_GMAIL_REFRESH_TOKEN") || !c.Owns(items, "INTAKE_SIDE_REFRESH_TOKEN") {
		t.Error("an entry doesn't own its own names")
	}
}
