// Command scheff-secrets keeps Scheff of Staff's secrets in one
// encrypted store on the server and renders them for the services,
// without a value ever being shown, printed or put on a command line.
// Design: scheff-of-staff docs/secrets.md (phase S2).
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/scheff-of-staff/scheff-secrets/internal/catalog"
	"github.com/scheff-of-staff/scheff-secrets/internal/render"
	"github.com/scheff-of-staff/scheff-secrets/internal/seal"
	"github.com/scheff-of-staff/scheff-secrets/internal/store"
	"golang.org/x/term"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

const defaultDir = "/opt/scheff-of-staff/secrets"

const usage = `scheff-secrets: Scheff of Staff's secrets, kept encrypted on the server.
No command prints a value or takes one as an argument; values come from
stdin or a hidden prompt.

Usage:
  scheff-secrets [-dir DIR] init
      First setup: a sealed server key, a recovery key (shown once) and an
      empty store.
  scheff-secrets [-dir DIR] status   -catalog FILE [-json]
      Every catalog entry: set or missing, length, when and how. Never a value.
      -json prints the same as JSON, for scripts.
  scheff-secrets [-dir DIR] set      -catalog FILE NAME
      Save a value read from stdin or a hidden prompt.
  scheff-secrets [-dir DIR] generate -catalog FILE [-replace] NAME
      Generate a random token for a generated secret.
  scheff-secrets [-dir DIR] render   -catalog FILE -env-out FILE [-many-out FILE] [-owner UID:GID]
      Write secrets.env (and the per-item file), mode 0600.
  scheff-secrets [-dir DIR] import   -catalog FILE [-replace]
      One-time move: a JSON object of NAME: value on stdin.
  scheff-secrets [-dir DIR] delete   -catalog FILE [-yes] NAME
      Remove a value the catalog no longer lists (retired or unknown);
      never a live secret. Asks first; -yes when there's no terminal.
  scheff-secrets [-dir DIR] recover
      Open the store with the recovery key (stdin or hidden prompt), seal a
      new server key and re-encrypt.
  scheff-secrets version

-catalog FILE is the catalog as JSON (scheff-of-staff's
scripts/secrets_catalog.py --json); "-" reads it from stdin (status and
render only). DIR defaults to $SCHEFF_SECRETS_DIR, then ` + defaultDir + `.
`

// Swappable in tests: the sealer and terminal checks.
var (
	newSealer  = func() seal.Sealer { return seal.SystemdCreds{Name: "scheff-secrets-server-key"} }
	isTTY      = func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
	readHidden = func(f *os.File) (string, error) {
		b, err := term.ReadPassword(int(f.Fd()))
		return string(b), err
	}
)

type env struct {
	stdin          *os.File
	stdout, stderr io.Writer
	stdoutTTY      bool
}

var errUsage = errors.New("usage")

func run(args []string, e env) int {
	global := flag.NewFlagSet("scheff-secrets", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	dir := global.String("dir", "", "store directory")
	if err := global.Parse(args); err != nil || global.NArg() == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	if *dir == "" {
		*dir = os.Getenv("SCHEFF_SECRETS_DIR")
	}
	if *dir == "" {
		*dir = defaultDir
	}
	st := &store.Store{Dir: *dir, Sealer: newSealer()}
	cmd, rest := global.Arg(0), global.Args()[1:]

	var err error
	code := 0
	switch cmd {
	case "version":
		fmt.Fprintln(e.stdout, version)
	case "init":
		err = cmdInit(st, e)
	case "status":
		code, err = cmdStatus(st, rest, e)
	case "set":
		err = cmdSet(st, rest, e)
	case "generate":
		err = cmdGenerate(st, rest, e)
	case "render":
		code, err = cmdRender(st, rest, e)
	case "import":
		err = cmdImport(st, rest, e)
	case "delete":
		err = cmdDelete(st, rest, e)
	case "recover":
		err = cmdRecover(st, e)
	default:
		err = errUsage
	}
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(e.stderr, usage)
		return 2
	case err != nil:
		fmt.Fprintf(e.stderr, "✗ %v\n", err)
		return 1
	}
	return code
}

func main() {
	os.Exit(run(os.Args[1:], env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, stdoutTTY: isTTY(os.Stdout)}))
}

// --- init ---------------------------------------------------------------

func cmdInit(st *store.Store, e env) error {
	if !e.stdoutTTY {
		return errors.New("run init in your own terminal: the recovery key is shown there, once, and nowhere else")
	}
	rec, err := st.Init()
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, `Store created in %s.

Your recovery key. It's shown this once. Keep it in your password manager:
it's the only way to open the store on another machine, or after the
server key is lost.

    %s

It won't be shown again.
`, st.Dir, rec)
	return nil
}

// --- status -------------------------------------------------------------

// statusItem is one line of status -json: never a value.
type statusItem struct {
	Name   string `json:"name"`
	Entry  string `json:"entry"` // its catalog entry ("" when it has none)
	Set    bool   `json:"set"`
	Length int    `json:"length,omitempty"`
	How    string `json:"how,omitempty"`
	When   string `json:"when,omitempty"` // date it was set
}

func newItem(name, entry string, v store.Value) statusItem {
	it := statusItem{Name: name, Entry: entry, Set: v.V != "", Length: len(v.V), How: v.How}
	if !v.Set.IsZero() {
		it.When = v.Set.Format("2006-01-02")
	}
	return it
}

func cmdStatus(st *store.Store, args []string, e env) (int, error) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	asJSON := fs.Bool("json", false, "")
	if fs.Parse(args) != nil || *catPath == "" || fs.NArg() != 0 {
		return 0, errUsage
	}
	out := e.stdout
	if *asJSON {
		out = io.Discard
	}
	var all []statusItem
	cat, err := loadCatalog(*catPath, e.stdin)
	if err != nil {
		return 0, err
	}
	doc, err := st.Load()
	if err != nil {
		return 0, err
	}
	fails, looks := 0, 0
	seen := map[string]bool{}
	for _, c := range cat.Secrets {
		if c.Many() {
			items := 0
			for _, n := range doc.Names() {
				if cat.Owns(c, n) {
					seen[n] = true
					items++
					all = append(all, newItem(n, c.Name, doc.Values[n]))
					fmt.Fprintf(out, "✓ %s\n", describe(n, doc.Values[n]))
				}
			}
			if items == 0 {
				fmt.Fprintf(out, "· %s: none set\n", c.Name)
			}
			continue
		}
		seen[c.Name] = true
		v, ok := doc.Values[c.Name]
		all = append(all, newItem(c.Name, c.Name, v))
		switch {
		case ok && v.V != "":
			fmt.Fprintf(out, "✓ %s\n", describe(c.Name, v))
		case c.Required == "always":
			fails++
			fmt.Fprintf(out, "✗ %s: missing, and the stack needs it\n", c.Name)
		case strings.HasPrefix(c.Required, "profile "):
			looks++
			fmt.Fprintf(out, "! %s: missing, and the %s profile needs it\n", c.Name, strings.TrimPrefix(c.Required, "profile "))
		case c.Unused != "":
			fmt.Fprintf(out, "· %s: not set (not used yet)\n", c.Name)
		default:
			fmt.Fprintf(out, "· %s: not set (that feature stays off)\n", c.Name)
		}
	}
	for _, n := range doc.Names() {
		if seen[n] {
			continue
		}
		all = append(all, newItem(n, "", doc.Values[n]))
		if cat.IsRetired(n) {
			fmt.Fprintf(out, "· %s: retired, safe to delete\n", n)
			continue
		}
		looks++
		fmt.Fprintf(out, "! %s: in the store but not in the catalog\n", n)
	}
	switch {
	case *asJSON:
		if err := json.NewEncoder(e.stdout).Encode(struct {
			Secrets  []statusItem `json:"secrets"`
			Problems int          `json:"problems"`
			ToLookAt int          `json:"to_look_at"`
		}{all, fails, looks}); err != nil {
			return 0, err
		}
	case fails > 0 && looks > 0:
		fmt.Fprintf(out, "%d problem(s), %d to look at\n", fails, looks)
	case fails > 0:
		fmt.Fprintf(out, "%d problem(s)\n", fails)
	case looks > 0:
		fmt.Fprintf(out, "no problems, %d to look at\n", looks)
	default:
		fmt.Fprintln(out, "all set")
	}
	if fails > 0 {
		return 1, nil
	}
	return 0, nil
}

func describe(name string, v store.Value) string {
	when := ""
	if !v.Set.IsZero() {
		when = ", " + v.How + " " + v.Set.Format("2006-01-02")
	}
	return fmt.Sprintf("%s: set (%d characters%s)", name, len(v.V), when)
}

// --- set and generate -----------------------------------------------------

func cmdSet(st *store.Store, args []string, e env) error {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	if fs.Parse(args) != nil || *catPath == "" || *catPath == "-" || fs.NArg() != 1 {
		return errUsage
	}
	name := fs.Arg(0)
	cat, err := loadCatalog(*catPath, nil)
	if err != nil {
		return err
	}
	entry, ok := cat.Lookup(name)
	if !ok {
		return fmt.Errorf("%s isn't in the catalog", name)
	}
	if entry.Rotate == "never" {
		doc, err := st.Load()
		if err != nil {
			return err
		}
		if v, ok := doc.Values[name]; ok && v.V != "" {
			return fmt.Errorf("%s is set and must never be replaced (rotate = never in the catalog): what it encrypts would stop opening", name)
		}
	}
	value, err := readSecret(e, "Value for "+name+" (hidden): ")
	if err != nil {
		return err
	}
	if entry.Generated() && len(value) < 16 {
		return fmt.Errorf("%s: a generated secret needs at least 16 characters", name)
	}
	how := store.Entered
	if entry.Kind == "consent" {
		how = store.Consented
	}
	if err := st.Put(name, value, how); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "✓ %s: saved (%d characters). Render, then recreate %s.\n", name, len(value), users(entry))
	return nil
}

func cmdGenerate(st *store.Store, args []string, e env) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	replace := fs.Bool("replace", false, "")
	if fs.Parse(args) != nil || *catPath == "" || *catPath == "-" || fs.NArg() != 1 {
		return errUsage
	}
	name := fs.Arg(0)
	cat, err := loadCatalog(*catPath, nil)
	if err != nil {
		return err
	}
	entry, ok := cat.Lookup(name)
	switch {
	case !ok:
		return fmt.Errorf("%s isn't in the catalog", name)
	case !entry.Generated():
		return fmt.Errorf("%s is %s, not generated; use set", name, entry.Kind)
	case entry.Rotate == "never" && *replace:
		return fmt.Errorf("%s must never be rotated (%s)", name, entry.Name)
	}
	if !*replace {
		doc, err := st.Load()
		if err != nil {
			return err
		}
		if v, ok := doc.Values[name]; ok && v.V != "" {
			return fmt.Errorf("%s is already set; -replace makes a new value (a rotation)", name)
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	value := hex.EncodeToString(buf)
	if err := st.Put(name, value, store.Generated); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "✓ %s: generated (%d characters). Render, then recreate %s.\n", name, len(value), users(entry))
	return nil
}

func users(e *catalog.Entry) string {
	if len(e.UsedBy) == 0 {
		return "nothing (not used yet)"
	}
	return strings.Join(e.UsedBy, ", ")
}

// --- render ---------------------------------------------------------------

func cmdRender(st *store.Store, args []string, e env) (int, error) {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	envOut := fs.String("env-out", "", "")
	manyOut := fs.String("many-out", "", "")
	owner := fs.String("owner", "", "")
	if fs.Parse(args) != nil || *catPath == "" || *envOut == "" || fs.NArg() != 0 {
		return 0, errUsage
	}
	uid, gid, err := parseOwner(*owner)
	if err != nil {
		return 0, err
	}
	cat, err := loadCatalog(*catPath, e.stdin)
	if err != nil {
		return 0, err
	}
	doc, err := st.Load()
	if err != nil {
		return 0, err
	}
	res, err := render.Build(cat, doc)
	if err != nil {
		return 0, err
	}
	if err := store.WriteFile(*envOut, res.Env, 0o600, uid, gid); err != nil {
		return 0, err
	}
	fmt.Fprintf(e.stdout, "✓ %s: %d values, %d not set\n", *envOut, res.Count, res.Empty)
	if *manyOut != "" {
		body := res.Many
		if body == nil {
			body = []byte{}
		}
		if err := store.WriteFile(*manyOut, body, 0o600, uid, gid); err != nil {
			return 0, err
		}
		fmt.Fprintf(e.stdout, "✓ %s: %d values\n", *manyOut, res.Items)
	}
	for _, n := range res.Missing {
		fmt.Fprintf(e.stdout, "✗ %s: missing, and the stack needs it\n", n)
	}
	if len(res.Missing) > 0 {
		return 1, nil
	}
	return 0, nil
}

func parseOwner(s string) (int, int, error) {
	if s == "" {
		return -1, -1, nil
	}
	u, g, ok := strings.Cut(s, ":")
	uid, err1 := strconv.Atoi(u)
	gid, err2 := strconv.Atoi(g)
	if !ok || err1 != nil || err2 != nil || uid < 0 || gid < 0 {
		return 0, 0, errors.New("-owner must be UID:GID (numbers)")
	}
	return uid, gid, nil
}

// --- import ---------------------------------------------------------------

func cmdImport(st *store.Store, args []string, e env) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	replace := fs.Bool("replace", false, "")
	if fs.Parse(args) != nil || *catPath == "" || *catPath == "-" || fs.NArg() != 0 {
		return errUsage
	}
	cat, err := loadCatalog(*catPath, nil)
	if err != nil {
		return err
	}
	var in map[string]string
	if err := json.NewDecoder(io.LimitReader(e.stdin, 4<<20)).Decode(&in); err != nil {
		return errors.New("import reads a JSON object of NAME: value on stdin")
	}
	var unknown []string
	for name, v := range in {
		if _, ok := cat.Lookup(name); !ok {
			unknown = append(unknown, name)
			continue
		}
		if err := store.CheckValue(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("not in the catalog, nothing imported: %s", strings.Join(unknown, ", "))
	}
	added, kept := 0, 0
	err = st.Update(func(d *store.Doc) error {
		for name, v := range in {
			if old, ok := d.Values[name]; ok && old.V != "" && !*replace {
				kept++
				continue
			}
			d.Values[name] = store.Value{V: v, Set: time.Now().UTC(), How: store.Imported}
			added++
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "✓ imported %d values; kept %d already in the store\n", added, kept)
	return nil
}

// --- delete ---------------------------------------------------------------

func cmdDelete(st *store.Store, args []string, e env) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	catPath := fs.String("catalog", "", "")
	yes := fs.Bool("yes", false, "")
	if fs.Parse(args) != nil || *catPath == "" || *catPath == "-" || fs.NArg() != 1 {
		return errUsage
	}
	name := fs.Arg(0)
	cat, err := loadCatalog(*catPath, nil)
	if err != nil {
		return err
	}
	if entry, ok := cat.Lookup(name); ok {
		return fmt.Errorf("%s is in the catalog (%s), so something may use it; retire it from the catalog first", name, entry.Name)
	}
	doc, err := st.Load()
	if err != nil {
		return err
	}
	if _, ok := doc.Values[name]; !ok {
		return fmt.Errorf("%s isn't in the store", name)
	}
	if !*yes {
		if e.stdin == nil || !isTTY(e.stdin) {
			return fmt.Errorf("deleting %s needs a yes: run it in a terminal, or add -yes", name)
		}
		fmt.Fprintf(e.stderr, "Delete %s from the store? Backups made before now still hold it. [y/N] ", name)
		line, _ := bufio.NewReader(e.stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return fmt.Errorf("%s kept", name)
		}
	}
	if err := st.Delete(name); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "✓ %s: deleted\n", name)
	return nil
}

// --- recover --------------------------------------------------------------

func cmdRecover(st *store.Store, e env) error {
	key, err := readSecret(e, "Recovery key (hidden): ")
	if err != nil {
		return err
	}
	if err := st.Recover(key); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "✓ new server key sealed; the store is re-encrypted to it and the recovery key")
	return nil
}

// --- helpers ----------------------------------------------------------------

func loadCatalog(path string, stdin *os.File) (*catalog.Catalog, error) {
	if path == "-" {
		if stdin == nil {
			return nil, errors.New("the catalog can't come from stdin here (stdin carries the value)")
		}
		return catalog.Parse(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return catalog.Parse(f)
}

// readSecret reads a value from stdin when it's piped, or from a hidden
// prompt on a terminal. Only one trailing newline is removed.
func readSecret(e env, label string) (string, error) {
	if e.stdin == nil {
		return "", errors.New("no stdin")
	}
	if isTTY(e.stdin) {
		fmt.Fprint(e.stderr, label)
		v, err := readHidden(e.stdin)
		fmt.Fprintln(e.stderr)
		return v, err
	}
	b, err := io.ReadAll(io.LimitReader(e.stdin, 64<<10))
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	return s, nil
}
