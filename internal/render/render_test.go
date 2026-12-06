package render

import (
	"strings"
	"testing"

	"github.com/scheff-of-staff/scheff-secrets/internal/catalog"
	"github.com/scheff-of-staff/scheff-secrets/internal/store"
)

const cat = `{"secrets": [
  {"name": "LITELLM_MASTER_KEY", "kind": "generated", "used_by": ["litellm"], "required": "always"},
  {"name": "N8N_ENCRYPTION_KEY", "kind": "generated", "used_by": ["n8n"], "required": "always"},
  {"name": "OPENAI_API_KEY", "kind": "entered", "used_by": ["litellm"], "required": "optional"},
  {"name": "INTAKE_*_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"},
  {"name": "TAILSCALE_AUTHKEY", "kind": "entered", "used_by": ["deploy"], "required": "optional"}
]}`

func TestBuild(t *testing.T) {
	c, err := catalog.Parse(strings.NewReader(cat))
	if err != nil {
		t.Fatal(err)
	}
	doc := &store.Doc{Values: map[string]store.Value{
		"LITELLM_MASTER_KEY":        {V: "master-value"},
		"TAILSCALE_AUTHKEY":         {V: "tskey-deploy-only"},
		"INTAKE_SIDE_REFRESH_TOKEN": {V: "1//side"},
		"INTAKE_WORK_REFRESH_TOKEN": {V: "1//work"},
	}}
	res, err := Build(c, doc)
	if err != nil {
		t.Fatal(err)
	}
	env := string(res.Env)
	if !strings.Contains(env, "LITELLM_MASTER_KEY=master-value\n") || res.Count != 1 {
		t.Errorf("env:\n%s", env)
	}
	if strings.Contains(env, "TAILSCALE_AUTHKEY") || strings.Contains(env, "INTAKE_") {
		t.Errorf("env holds a deploy-only or per-item value:\n%s", env)
	}
	many := string(res.Many)
	if res.Items != 2 || !strings.Contains(many, "INTAKE_SIDE_REFRESH_TOKEN=1//side\n") {
		t.Errorf("many:\n%s", many)
	}
	if len(res.Missing) != 1 || res.Missing[0] != "N8N_ENCRYPTION_KEY" {
		t.Errorf("missing = %v", res.Missing)
	}
}

func TestBuildRefusesAnUnsafeValue(t *testing.T) {
	c, _ := catalog.Parse(strings.NewReader(cat))
	doc := &store.Doc{Values: map[string]store.Value{"LITELLM_MASTER_KEY": {V: "has space"}}}
	if _, err := Build(c, doc); err == nil {
		t.Error("rendered a value an env file can't hold")
	}
}

func TestBuildKeepsAnExactNameOutOfThePerItemFile(t *testing.T) {
	c, err := catalog.Parse(strings.NewReader(strings.Replace(cat, `"secrets": [`,
		`"secrets": [{"name": "INTAKE_GMAIL_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	doc := &store.Doc{Values: map[string]store.Value{
		"INTAKE_GMAIL_REFRESH_TOKEN": {V: "1//main"},
		"INTAKE_SIDE_REFRESH_TOKEN":  {V: "1//side"},
	}}
	res, err := Build(c, doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Env), "INTAKE_GMAIL_REFRESH_TOKEN=1//main\n") {
		t.Errorf("env lacks the main token:\n%s", res.Env)
	}
	if res.Items != 1 || strings.Contains(string(res.Many), "INTAKE_GMAIL") {
		t.Errorf("per-item file holds the main token (%d items):\n%s", res.Items, res.Many)
	}
}

// Every name the stack reads is in secrets.env, empty when it isn't
// set, as in the .env it replaces: compose then never meets an unset
// variable (it warns on each one, on every command).
func TestBuildWritesUnsetSecretsEmpty(t *testing.T) {
	c, _ := catalog.Parse(strings.NewReader(cat))
	doc := &store.Doc{Values: map[string]store.Value{"LITELLM_MASTER_KEY": {V: "master-value"}}}
	res, err := Build(c, doc)
	if err != nil {
		t.Fatal(err)
	}
	env := string(res.Env)
	for _, want := range []string{"LITELLM_MASTER_KEY=master-value\n", "OPENAI_API_KEY=\n", "N8N_ENCRYPTION_KEY=\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %q:\n%s", want, env)
		}
	}
	if strings.Contains(env, "TAILSCALE_AUTHKEY") || strings.Contains(env, "INTAKE_") {
		t.Errorf("env holds a deploy-only or per-item name:\n%s", env)
	}
	if res.Count != 1 || res.Empty != 2 {
		t.Errorf("count %d, empty %d", res.Count, res.Empty)
	}
	if len(res.Missing) != 1 || res.Missing[0] != "N8N_ENCRYPTION_KEY" {
		t.Errorf("missing = %v", res.Missing)
	}
}
