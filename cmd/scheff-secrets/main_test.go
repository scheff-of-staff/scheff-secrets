package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scheff-of-staff/scheff-secrets/internal/seal"
)

// fileSealer stands in for systemd-creds: it writes the key as is.
type fileSealer struct{}

func (fileSealer) Seal(p []byte, path string) error   { return os.WriteFile(path, p, 0o600) }
func (fileSealer) Unseal(path string) ([]byte, error) { return os.ReadFile(path) }

const catalogJSON = `{"secrets": [
  {"name": "LITELLM_MASTER_KEY", "kind": "generated", "used_by": ["litellm", "n8n"], "required": "always"},
  {"name": "N8N_ENCRYPTION_KEY", "kind": "generated", "used_by": ["n8n"], "required": "always", "rotate": "never"},
  {"name": "OPENAI_API_KEY", "kind": "entered", "used_by": ["litellm"], "required": "optional"},
  {"name": "WRITER_TOKEN", "kind": "generated", "used_by": ["scheff-writer"], "required": "profile writer"},
  {"name": "INTAKE_*_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"}
], "retired": ["OLD_TOKEN"]}`

// Values planted in the store; no command output may contain them.
var planted = []string{
	"sk-planted-openai-0123456789",
	"planted-n8n-key-0123456789abcdef",
	"1//planted-side-mailbox-token",
}

type harness struct {
	t            *testing.T
	dir, catalog string
	stdinTTY     bool
	hidden       string
	out, errb    bytes.Buffer
	allOutput    strings.Builder
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, dir: filepath.Join(t.TempDir(), "secrets")}
	h.catalog = filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(h.catalog, []byte(catalogJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	oldSealer, oldTTY, oldHidden := newSealer, isTTY, readHidden
	newSealer = func() seal.Sealer { return fileSealer{} }
	isTTY = func(f *os.File) bool { return h.stdinTTY }
	readHidden = func(*os.File) (string, error) { return h.hidden, nil }
	t.Cleanup(func() { newSealer, isTTY, readHidden = oldSealer, oldTTY, oldHidden })
	return h
}

// run runs a command with stdin text; stdoutTTY says whether stdout is
// a terminal.
func (h *harness) run(stdin string, stdoutTTY bool, args ...string) (int, string, string) {
	h.t.Helper()
	f := filepath.Join(h.t.TempDir(), "stdin")
	_ = os.WriteFile(f, []byte(stdin), 0o600)
	in, _ := os.Open(f)
	defer in.Close()
	h.out.Reset()
	h.errb.Reset()
	code := run(append([]string{"-dir", h.dir}, args...), env{stdin: in, stdout: &h.out, stderr: &h.errb, stdoutTTY: stdoutTTY})
	h.allOutput.WriteString(h.out.String() + h.errb.String())
	return code, h.out.String(), h.errb.String()
}

func (h *harness) init() string {
	h.t.Helper()
	code, out, errs := h.run("", true, "init")
	if code != 0 {
		h.t.Fatalf("init: %d %s", code, errs)
	}
	return out
}

func TestVersionAndUsage(t *testing.T) {
	h := newHarness(t)
	if code, out, _ := h.run("", false, "version"); code != 0 || strings.TrimSpace(out) != version {
		t.Errorf("version: %d %q", code, out)
	}
	if code, _, errs := h.run("", false, "nope"); code != 2 || !strings.Contains(errs, "Usage:") {
		t.Errorf("unknown command: %d", code)
	}
}

func TestInitShowsTheRecoveryKeyOnceOnATerminal(t *testing.T) {
	h := newHarness(t)
	if code, _, errs := h.run("", false, "init"); code != 1 || !strings.Contains(errs, "your own terminal") {
		t.Fatalf("init without a terminal: %d %q", code, errs)
	}
	out := h.init()
	if strings.Count(out, "AGE-SECRET-KEY-1") != 1 || !strings.Contains(out, "won't be shown again") {
		t.Fatalf("init output:\n%s", out)
	}
	key := out[strings.Index(out, "AGE-SECRET-KEY-1"):]
	key = strings.Fields(key)[0]
	if code, _, _ := h.run("", true, "init"); code != 1 {
		t.Error("a second init succeeded")
	}
	for _, f := range []string{"activity.log", "recovery.pub", "store.age"} {
		b, _ := os.ReadFile(filepath.Join(h.dir, f))
		if strings.Contains(string(b), key) {
			t.Errorf("%s holds the recovery key", f)
		}
	}
}

func TestEveryCommandKeepsValuesOutOfItsOutput(t *testing.T) {
	h := newHarness(t)
	h.init()
	h.allOutput.Reset() // init's recovery key is meant to be shown

	// generate, set (piped), import
	if code, _, errs := h.run("", false, "generate", "-catalog", h.catalog, "LITELLM_MASTER_KEY"); code != 0 {
		t.Fatalf("generate: %s", errs)
	}
	if code, _, errs := h.run(planted[0]+"\n", false, "set", "-catalog", h.catalog, "OPENAI_API_KEY"); code != 0 {
		t.Fatalf("set: %s", errs)
	}
	imp := `{"N8N_ENCRYPTION_KEY": "` + planted[1] + `", "INTAKE_SIDE_REFRESH_TOKEN": "` + planted[2] + `"}`
	if code, out, errs := h.run(imp, false, "import", "-catalog", h.catalog); code != 0 || !strings.Contains(out, "imported 2 values") {
		t.Fatalf("import: %d %s %s", code, out, errs)
	}

	// status: every value by length, nothing missing that's required
	code, out, _ := h.run("", false, "status", "-catalog", h.catalog)
	if code != 0 || !strings.Contains(out, "✓ OPENAI_API_KEY: set (28 characters, entered") ||
		!strings.Contains(out, "✓ INTAKE_SIDE_REFRESH_TOKEN: set") ||
		!strings.Contains(out, "! WRITER_TOKEN: missing, and the writer profile needs it") {
		t.Fatalf("status %d:\n%s", code, out)
	}

	// render: the files hold the values, mode 0600
	envOut := filepath.Join(t.TempDir(), "secrets.env")
	manyOut := filepath.Join(t.TempDir(), "intake-sources.env")
	if code, _, errs := h.run("", false, "render", "-catalog", h.catalog, "-env-out", envOut, "-many-out", manyOut); code != 0 {
		t.Fatalf("render: %s", errs)
	}
	envb, _ := os.ReadFile(envOut)
	manyb, _ := os.ReadFile(manyOut)
	if !strings.Contains(string(envb), "OPENAI_API_KEY="+planted[0]+"\n") || !strings.Contains(string(envb), "N8N_ENCRYPTION_KEY="+planted[1]) {
		t.Errorf("secrets.env lacks values")
	}
	if !strings.Contains(string(manyb), "INTAKE_SIDE_REFRESH_TOKEN="+planted[2]) || strings.Contains(string(envb), "INTAKE_SIDE") {
		t.Errorf("per-item file wrong")
	}
	for _, p := range []string{envOut, manyOut} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", p, fi.Mode().Perm())
		}
	}

	// The generated value never appeared either.
	gen := ""
	for _, l := range strings.Split(string(envb), "\n") {
		if strings.HasPrefix(l, "LITELLM_MASTER_KEY=") {
			gen = strings.TrimPrefix(l, "LITELLM_MASTER_KEY=")
		}
	}
	if len(gen) != 48 {
		t.Fatalf("generated value length %d", len(gen))
	}
	for _, v := range append(planted, gen) {
		if strings.Contains(h.allOutput.String(), v) {
			t.Errorf("a value reached the output: %q…", v[:8])
		}
	}
	logb, _ := os.ReadFile(filepath.Join(h.dir, "activity.log"))
	for _, v := range append(planted, gen) {
		if strings.Contains(string(logb), v) {
			t.Errorf("a value reached the activity log")
		}
	}
}

func TestSetReadsAHiddenPromptOnATerminal(t *testing.T) {
	h := newHarness(t)
	h.init()
	h.stdinTTY, h.hidden = true, planted[0]
	code, out, errs := h.run("", false, "set", "-catalog", h.catalog, "OPENAI_API_KEY")
	if code != 0 || !strings.Contains(errs, "Value for OPENAI_API_KEY (hidden)") || strings.Contains(out+errs, planted[0]) {
		t.Fatalf("set on a terminal: %d %q %q", code, out, errs)
	}
}

func TestRefusals(t *testing.T) {
	h := newHarness(t)
	h.init()
	cases := []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"unknown name", "v-0123456789abcdef", []string{"set", "-catalog", h.catalog, "NOPE"}, "isn't in the catalog"},
		{"unsafe value", "has space", []string{"set", "-catalog", h.catalog, "OPENAI_API_KEY"}, "env file"},
		{"short generated", "short", []string{"set", "-catalog", h.catalog, "LITELLM_MASTER_KEY"}, "at least 16"},
		{"generate an entered key", "", []string{"generate", "-catalog", h.catalog, "OPENAI_API_KEY"}, "not generated"},
		{"rotate a never key", "", []string{"generate", "-catalog", h.catalog, "-replace", "N8N_ENCRYPTION_KEY"}, "never"},
		{"import unknown", `{"OPENAI_API_KEY": "fake-value-for-the-test", "NOPE": "v"}`, []string{"import", "-catalog", h.catalog}, "nothing imported: NOPE"},
		{"catalog on stdin for set", "v", []string{"set", "-catalog", "-", "OPENAI_API_KEY"}, "Usage"},
	}
	for _, c := range cases {
		code, _, errs := h.run(c.stdin, false, c.args...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %q", c.name, code, errs)
		}
	}
	// The refused import stored nothing.
	_, out, _ := h.run("", false, "status", "-catalog", h.catalog)
	if strings.Contains(out, "✓ OPENAI_API_KEY") {
		t.Error("a refused import stored a value")
	}
	// Generating twice needs -replace.
	h.run("", false, "generate", "-catalog", h.catalog, "LITELLM_MASTER_KEY")
	if code, _, errs := h.run("", false, "generate", "-catalog", h.catalog, "LITELLM_MASTER_KEY"); code == 0 || !strings.Contains(errs, "-replace") {
		t.Errorf("second generate: %d %q", code, errs)
	}
}

func TestStatusFailsOnAMissingRequiredSecret(t *testing.T) {
	h := newHarness(t)
	h.init()
	code, out, _ := h.run("", false, "status", "-catalog", h.catalog)
	if code != 1 || !strings.Contains(out, "✗ LITELLM_MASTER_KEY: missing, and the stack needs it") || !strings.Contains(out, "2 problem(s)") {
		t.Errorf("status %d:\n%s", code, out)
	}
	envOut := filepath.Join(t.TempDir(), "secrets.env")
	if code, out, _ := h.run("", false, "render", "-catalog", h.catalog, "-env-out", envOut); code != 1 || !strings.Contains(out, "✗ N8N_ENCRYPTION_KEY") {
		t.Errorf("render with missing required: %d %s", code, out)
	}
}

func TestRecoverCommand(t *testing.T) {
	h := newHarness(t)
	out := h.init()
	key := strings.Fields(out[strings.Index(out, "AGE-SECRET-KEY-1"):])[0]
	h.run(planted[0], false, "set", "-catalog", h.catalog, "OPENAI_API_KEY")
	_ = os.Remove(filepath.Join(h.dir, "server-key.cred"))
	if code, _, _ := h.run("", false, "status", "-catalog", h.catalog); code == 0 {
		t.Fatal("status worked without the server key")
	}
	if code, out, errs := h.run(key+"\n", false, "recover"); code != 0 || strings.Contains(out+errs, key) {
		t.Fatalf("recover: %d %q %q", code, out, errs)
	}
	if _, out, _ := h.run("", false, "status", "-catalog", h.catalog); !strings.Contains(out, "✓ OPENAI_API_KEY") {
		t.Errorf("after recover:\n%s", out)
	}
}

// The main mailbox's token fits the extra mailboxes' pattern; status
// lists it once, under its own entry.
func TestStatusListsAnExactNameOnce(t *testing.T) {
	h := newHarness(t)
	withMain := strings.Replace(catalogJSON, `"secrets": [`,
		`"secrets": [{"name": "INTAKE_GMAIL_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"},`, 1)
	if err := os.WriteFile(h.catalog, []byte(withMain), 0o600); err != nil {
		t.Fatal(err)
	}
	h.init()
	imp := `{"INTAKE_GMAIL_REFRESH_TOKEN": "1//main-token", "INTAKE_SIDE_REFRESH_TOKEN": "1//side-token"}`
	if code, _, errs := h.run(imp, false, "import", "-catalog", h.catalog); code != 0 {
		t.Fatalf("import: %s", errs)
	}
	_, out, _ := h.run("", false, "status", "-catalog", h.catalog)
	if n := strings.Count(out, "INTAKE_GMAIL_REFRESH_TOKEN:"); n != 1 {
		t.Errorf("listed %d times:\n%s", n, out)
	}
}

// status -json is for scripts (the hub's first-time setup): names,
// whether each is set, its length and how; never a value.
func TestStatusJSONHasNamesNotValues(t *testing.T) {
	h := newHarness(t)
	h.init()
	imp := `{"N8N_ENCRYPTION_KEY": "` + planted[1] + `", "INTAKE_SIDE_REFRESH_TOKEN": "` + planted[2] + `"}`
	if code, _, errs := h.run(imp, false, "import", "-catalog", h.catalog); code != 0 {
		t.Fatalf("import: %s", errs)
	}
	code, out, errs := h.run("", false, "status", "-catalog", h.catalog, "-json")
	if code != 1 { // LITELLM_MASTER_KEY is required and missing
		t.Errorf("exit %d: %s", code, errs)
	}
	for _, p := range planted {
		if strings.Contains(out, p) {
			t.Fatal("status -json printed a value")
		}
	}
	var doc struct {
		Secrets []struct {
			Name, Entry, How string
			Set              bool
			Length           int
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	by := map[string]int{}
	for i, s := range doc.Secrets {
		by[s.Name] = i
	}
	n8n := doc.Secrets[by["N8N_ENCRYPTION_KEY"]]
	if !n8n.Set || n8n.Length != len(planted[1]) || n8n.How != "imported" {
		t.Errorf("N8N_ENCRYPTION_KEY: %+v", n8n)
	}
	if i, ok := by["LITELLM_MASTER_KEY"]; !ok || doc.Secrets[i].Set {
		t.Errorf("LITELLM_MASTER_KEY should be listed, not set")
	}
	if i, ok := by["INTAKE_SIDE_REFRESH_TOKEN"]; !ok || doc.Secrets[i].Entry != "INTAKE_*_REFRESH_TOKEN" {
		t.Errorf("per-item value not listed under its entry")
	}
	if _, ok := by["INTAKE_*_REFRESH_TOKEN"]; ok {
		t.Errorf("the pattern itself is listed")
	}
}

// A secret marked rotate=never (n8n's credential key) can be set once,
// but set refuses to replace it, as generate -replace does.
func TestSetRefusesToReplaceANeverRotatedSecret(t *testing.T) {
	h := newHarness(t)
	h.init()
	if code, _, errs := h.run(planted[1]+"\n", false, "set", "-catalog", h.catalog, "N8N_ENCRYPTION_KEY"); code != 0 {
		t.Fatalf("first set: %s", errs)
	}
	code, _, errs := h.run("another-value-0123456789abcdef\n", false, "set", "-catalog", h.catalog, "N8N_ENCRYPTION_KEY")
	if code == 0 || !strings.Contains(errs, "never") {
		t.Errorf("replaced a rotate=never secret: %d %s", code, errs)
	}
}

// delete removes a value whose name the catalog no longer lists (a
// retired or unknown name), never a live secret; it asks first.
func TestDeleteOnlyWhatTheCatalogNoLongerLists(t *testing.T) {
	h := newHarness(t)
	h.init()
	imp := `{"OPENAI_API_KEY": "` + planted[0] + `"}`
	if code, _, errs := h.run(imp, false, "import", "-catalog", h.catalog); code != 0 {
		t.Fatalf("import: %s", errs)
	}
	// A live secret is refused, with or without -yes.
	if code, _, errs := h.run("", false, "delete", "-catalog", h.catalog, "-yes", "OPENAI_API_KEY"); code == 0 || !strings.Contains(errs, "catalog") {
		t.Fatalf("deleted a live secret: %d %s", code, errs)
	}
	// The catalog drops it (retired): now it can go, but not silently.
	retired := strings.Replace(catalogJSON, `  {"name": "OPENAI_API_KEY", "kind": "entered", "used_by": ["litellm"], "required": "optional"},
`, "", 1)
	if retired == catalogJSON {
		t.Fatal("test catalog didn't change")
	}
	if err := os.WriteFile(h.catalog, []byte(retired), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.run("", false, "delete", "-catalog", h.catalog, "OPENAI_API_KEY"); code == 0 || !strings.Contains(errs, "-yes") {
		t.Fatalf("deleted without a confirmation: %d %s", code, errs)
	}
	h.stdinTTY = true
	if code, _, _ := h.run("n\n", true, "delete", "-catalog", h.catalog, "OPENAI_API_KEY"); code == 0 {
		t.Fatal("deleted after a no")
	}
	code, out, errs := h.run("y\n", true, "delete", "-catalog", h.catalog, "OPENAI_API_KEY")
	if code != 0 || !strings.Contains(out, "OPENAI_API_KEY: deleted") {
		t.Fatalf("delete: %d %s %s", code, out, errs)
	}
	h.stdinTTY = false
	if _, out, _ := h.run("", false, "status", "-catalog", h.catalog); strings.Contains(out, "OPENAI_API_KEY") {
		t.Errorf("still in the store:\n%s", out)
	}
	if code, _, errs := h.run("", false, "delete", "-catalog", h.catalog, "-yes", "OPENAI_API_KEY"); code == 0 || !strings.Contains(errs, "isn't in the store") {
		t.Errorf("deleting a missing name: %d %s", code, errs)
	}
	logb, _ := os.ReadFile(filepath.Join(h.dir, "activity.log"))
	if !strings.Contains(string(logb), "OPENAI_API_KEY") || !strings.Contains(string(logb), "delete") || strings.Contains(string(logb), planted[0]) {
		t.Errorf("activity log: %s", logb)
	}
	if strings.Contains(h.allOutput.String(), planted[0]) {
		t.Error("a value was printed")
	}
}
