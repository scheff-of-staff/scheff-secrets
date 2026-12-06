package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// fileSealer stands in for systemd-creds in tests: it writes the
// secret to the file as is.
type fileSealer struct{}

func (fileSealer) Seal(p []byte, path string) error   { return os.WriteFile(path, p, 0o600) }
func (fileSealer) Unseal(path string) ([]byte, error) { return os.ReadFile(path) }

const planted = "planted-secret-value-0123456789abcdef"

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	s := &Store{Dir: filepath.Join(t.TempDir(), "secrets"), Sealer: fileSealer{},
		Now: func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }}
	rec, err := s.Init()
	if err != nil {
		t.Fatal(err)
	}
	return s, rec
}

func reopen(s *Store) *Store { return &Store{Dir: s.Dir, Sealer: s.Sealer, Now: s.Now} }

func TestInitPutLoad(t *testing.T) {
	s, rec := newStore(t)
	if !strings.HasPrefix(rec, "AGE-SECRET-KEY-1") {
		t.Fatalf("recovery key %q", rec[:10])
	}
	if err := s.Put("LITELLM_MASTER_KEY", planted, Generated); err != nil {
		t.Fatal(err)
	}
	doc, err := reopen(s).Load()
	if err != nil {
		t.Fatal(err)
	}
	v := doc.Values["LITELLM_MASTER_KEY"]
	if v.V != planted || v.How != Generated || v.Set.IsZero() {
		t.Fatalf("got %+v", v)
	}
	if fi, _ := os.Stat(s.Dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	for _, f := range []string{storeFile, serverKey, recoveryFile, activityFile} {
		if fi, err := os.Stat(filepath.Join(s.Dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, err, fi)
		}
	}
}

func TestInitRefusesAnExistingStore(t *testing.T) {
	s, _ := newStore(t)
	if _, err := reopen(s).Init(); !errors.Is(err, ErrExists) {
		t.Fatalf("second init: %v", err)
	}
}

func TestNoValueAtRestOrInTheLog(t *testing.T) {
	s, rec := newStore(t)
	if err := s.Put("A_TOKEN", planted, Entered); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{storeFile, activityFile, recoveryFile} {
		b, _ := os.ReadFile(filepath.Join(s.Dir, f))
		if strings.Contains(string(b), planted) || strings.Contains(string(b), rec) {
			t.Errorf("%s holds a value", f)
		}
	}
	logb, _ := os.ReadFile(filepath.Join(s.Dir, activityFile))
	if !strings.Contains(string(logb), `"name":"A_TOKEN"`) || !strings.Contains(string(logb), "set (entered)") {
		t.Errorf("activity log lacks the action: %s", logb)
	}
}

func TestWrongKeyAndTamperingFail(t *testing.T) {
	s, _ := newStore(t)
	_ = s.Put("A_TOKEN", planted, Entered)
	// A different server key.
	other, _ := age.GenerateX25519Identity()
	_ = os.WriteFile(filepath.Join(s.Dir, serverKey), []byte(other.String()), 0o600)
	if _, err := reopen(s).Load(); err == nil {
		t.Error("loaded with the wrong key")
	}
	// A flipped byte.
	s2, _ := newStore(t)
	_ = s2.Put("A_TOKEN", planted, Entered)
	p := filepath.Join(s2.Dir, storeFile)
	b, _ := os.ReadFile(p)
	b[len(b)-5] ^= 0xff
	_ = os.WriteFile(p, b, 0o600)
	if _, err := reopen(s2).Load(); err == nil {
		t.Error("loaded a tampered store")
	}
}

func TestFailedUpdateAndStrayTempFileLeaveTheStore(t *testing.T) {
	s, _ := newStore(t)
	_ = s.Put("A_TOKEN", planted, Entered)
	boom := errors.New("boom")
	if err := s.Update(func(d *Doc) error { d.Values["A_TOKEN"] = Value{V: "other"}; return boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	// A crash mid-write leaves a temporary file behind, never a half store.
	_ = os.WriteFile(filepath.Join(s.Dir, ".store.age.123"), []byte("garbage"), 0o600)
	doc, err := reopen(s).Load()
	if err != nil || doc.Values["A_TOKEN"].V != planted {
		t.Fatalf("store changed: %v %+v", err, doc)
	}
}

func TestRecover(t *testing.T) {
	s, rec := newStore(t)
	_ = s.Put("A_TOKEN", planted, Entered)
	oldKey, _ := os.ReadFile(filepath.Join(s.Dir, serverKey))
	// The server key is lost (new machine, new TPM).
	_ = os.Remove(filepath.Join(s.Dir, serverKey))
	if _, err := reopen(s).Load(); err == nil {
		t.Fatal("loaded without a server key")
	}
	if err := reopen(s).Recover("AGE-SECRET-KEY-1NOTAKEY"); err == nil {
		t.Error("accepted a bad recovery key")
	}
	wrong, _ := age.GenerateX25519Identity()
	if err := reopen(s).Recover(wrong.String()); err == nil {
		t.Error("accepted someone else's recovery key")
	}
	if err := reopen(s).Recover(rec); err != nil {
		t.Fatal(err)
	}
	newKey, _ := os.ReadFile(filepath.Join(s.Dir, serverKey))
	if string(newKey) == string(oldKey) {
		t.Error("recover kept the old server key")
	}
	doc, err := reopen(s).Load()
	if err != nil || doc.Values["A_TOKEN"].V != planted {
		t.Fatalf("after recover: %v", err)
	}
	// The recovery key still opens it.
	if err := reopen(s).Recover(rec); err != nil {
		t.Errorf("recovery key no longer works: %v", err)
	}
}

func TestCheckValue(t *testing.T) {
	for _, ok := range []string{"sk-abc123", "1//0gAbC-_.~+/=:@#%", strings.Repeat("a", 4096)} {
		if err := CheckValue(ok); err != nil {
			t.Errorf("%q refused: %v", ok[:8], err)
		}
	}
	for _, bad := range []string{"", "has space", "tab\there", "new\nline", `quote"`, "it's", "back`tick", "dollar$x", `back\slash`, strings.Repeat("a", maxValue+1)} {
		if CheckValue(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
