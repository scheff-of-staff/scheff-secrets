// Package store is the encrypted secrets store: one age-encrypted file
// (store.age) holding every value with when and how it was set,
// encrypted to two keys, the server key (sealed with systemd-creds) and
// the recovery key (kept offline by the operator). Writes are atomic
// and serialised by a lock; an activity log records names and actions,
// never values.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/scheff-of-staff/scheff-secrets/internal/seal"
)

const (
	storeFile    = "store.age"
	serverKey    = "server-key.cred"
	recoveryFile = "recovery.pub"
	activityFile = "activity.log"
	lockFile     = ".lock"
	docVersion   = 1
	maxValue     = 16 << 10
)

// How a value got into the store.
const (
	Generated = "generated"
	Entered   = "entered"
	Consented = "consented"
	Imported  = "imported"
)

// Value is one stored secret.
type Value struct {
	V   string    `json:"v"`
	Set time.Time `json:"set"`
	How string    `json:"how"`
}

// Doc is the decrypted store.
type Doc struct {
	Version int              `json:"version"`
	Values  map[string]Value `json:"values"`
}

// Names lists the stored names, sorted.
func (d *Doc) Names() []string {
	out := make([]string, 0, len(d.Values))
	for n := range d.Values {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Store is the store directory on the server.
type Store struct {
	Dir    string
	Sealer seal.Sealer
	Now    func() time.Time

	identity *age.X25519Identity // the server key, once unsealed
}

// ErrExists means init would overwrite an existing store or key.
var ErrExists = errors.New("a store already exists here")

func (s *Store) path(name string) string { return filepath.Join(s.Dir, name) }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Exists reports whether the store file is there.
func (s *Store) Exists() bool {
	_, err := os.Stat(s.path(storeFile))
	return err == nil
}

// Init creates the server key (sealed), the recovery key and an empty
// store. It returns the recovery key's secret, which the caller shows
// once and never stores.
func (s *Store) Init() (string, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return "", err
	}
	unlock, err := s.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	for _, f := range []string{storeFile, serverKey, recoveryFile} {
		if _, err := os.Stat(s.path(f)); err == nil {
			return "", ErrExists
		}
	}
	server, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	recovery, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	if err := s.Sealer.Seal([]byte(server.String()), s.path(serverKey)); err != nil {
		return "", fmt.Errorf("sealing the server key: %w", err)
	}
	if err := writeAtomic(s.path(recoveryFile), []byte(recovery.Recipient().String()+"\n"), 0o600); err != nil {
		return "", err
	}
	s.identity = server
	if err := s.save(&Doc{Version: docVersion, Values: map[string]Value{}}); err != nil {
		return "", err
	}
	s.log("", "init", "ok")
	return recovery.String(), nil
}

// Load decrypts the store with the server key.
func (s *Store) Load() (*Doc, error) {
	id, err := s.serverIdentity()
	if err != nil {
		return nil, err
	}
	return s.decrypt(id)
}

// Update loads the store, applies fn and saves the result, under the
// lock. Nothing is written if fn fails.
func (s *Store) Update(fn func(*Doc) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	doc, err := s.Load()
	if err != nil {
		return err
	}
	if err := fn(doc); err != nil {
		return err
	}
	return s.save(doc)
}

// Put sets one value (under Update) and logs the action, never the value.
func (s *Store) Put(name, value, how string) error {
	if err := CheckValue(value); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	err := s.Update(func(d *Doc) error {
		d.Values[name] = Value{V: value, Set: s.now(), How: how}
		return nil
	})
	result := "ok"
	if err != nil {
		result = "failed"
	}
	s.log(name, "set ("+how+")", result)
	return err
}

// Recover opens the store with the recovery key, seals a new server
// key, and re-encrypts the store to the new server key and the same
// recovery key. Used on a new server, or when the old key can't be
// opened (a new TPM, a lost credential).
// Delete removes one value. The caller decides whether it may go (the
// command allows only names the catalog no longer lists).
func (s *Store) Delete(name string) error {
	err := s.Update(func(d *Doc) error {
		if _, ok := d.Values[name]; !ok {
			return fmt.Errorf("%s isn't in the store", name)
		}
		delete(d.Values, name)
		return nil
	})
	result := "ok"
	if err != nil {
		result = "failed"
	}
	s.log(name, "delete", result)
	return err
}

func (s *Store) Recover(recoverySecret string) error {
	rec, err := age.ParseX25519Identity(strings.TrimSpace(recoverySecret))
	if err != nil {
		return errors.New("that isn't an age recovery key (AGE-SECRET-KEY-1…)")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	doc, err := s.decrypt(rec)
	if err != nil {
		return errors.New("the recovery key doesn't open this store")
	}
	if want, err := s.recoveryRecipient(); err == nil && want.String() != rec.Recipient().String() {
		return errors.New("the recovery key doesn't match recovery.pub")
	}
	server, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	if err := s.Sealer.Seal([]byte(server.String()), s.path(serverKey)); err != nil {
		return fmt.Errorf("sealing the new server key: %w", err)
	}
	if err := writeAtomic(s.path(recoveryFile), []byte(rec.Recipient().String()+"\n"), 0o600); err != nil {
		return err
	}
	s.identity = server
	if err := s.save(doc); err != nil {
		return err
	}
	s.log("", "recover", "ok")
	return nil
}

func (s *Store) serverIdentity() (*age.X25519Identity, error) {
	if s.identity != nil {
		return s.identity, nil
	}
	raw, err := s.Sealer.Unseal(s.path(serverKey))
	if err != nil {
		return nil, err
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("the server key is damaged")
	}
	s.identity = id
	return id, nil
}

func (s *Store) recoveryRecipient() (*age.X25519Recipient, error) {
	raw, err := os.ReadFile(s.path(recoveryFile))
	if err != nil {
		return nil, err
	}
	return age.ParseX25519Recipient(strings.TrimSpace(string(raw)))
}

func (s *Store) decrypt(id age.Identity) (*Doc, error) {
	f, err := os.Open(s.path(storeFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := age.Decrypt(f, id)
	if err != nil {
		return nil, errors.New("the store can't be opened with this key, or it was changed")
	}
	var doc Doc
	if err := json.NewDecoder(io.LimitReader(r, 8<<20)).Decode(&doc); err != nil {
		return nil, errors.New("the store is damaged")
	}
	if doc.Version != docVersion {
		return nil, fmt.Errorf("store version %d isn't one this command reads", doc.Version)
	}
	if doc.Values == nil {
		doc.Values = map[string]Value{}
	}
	return &doc, nil
}

func (s *Store) save(doc *Doc) error {
	server, err := s.serverIdentity()
	if err != nil {
		return err
	}
	rec, err := s.recoveryRecipient()
	if err != nil {
		return fmt.Errorf("reading recovery.pub: %w", err)
	}
	plain, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, server.Recipient(), rec)
	if err != nil {
		return err
	}
	if _, err := w.Write(plain); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return writeAtomic(s.path(storeFile), buf.Bytes(), 0o600)
}

// lock serialises writers with an exclusive lock on .lock.
func (s *Store) lock() (func(), error) {
	f, err := os.OpenFile(s.path(lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// log appends one line to the activity log: time, name, action,
// result. Never a value. Logging failures don't stop the action.
func (s *Store) log(name, action, result string) {
	line, _ := json.Marshal(map[string]string{
		"time": s.now().Format(time.RFC3339), "name": name, "action": action, "result": result,
	})
	f, err := os.OpenFile(s.path(activityFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// CheckValue refuses values that can't be written safely to an env
// file: empty, too long, or holding whitespace, quotes, "$", a
// backslash or control characters.
func CheckValue(v string) error {
	switch {
	case v == "":
		return errors.New("empty value")
	case len(v) > maxValue:
		return errors.New("value too long")
	}
	for _, r := range v {
		if r < 0x21 || r == 0x7f || strings.ContainsRune("\"'`$\\", r) {
			return errors.New("value has whitespace, quotes, $, a backslash or a control character, which an env file can't hold safely")
		}
	}
	return nil
}

// writeAtomic writes to a temporary file in the same directory, syncs
// it, then renames it over path: a crash leaves the old file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// WriteFile is writeAtomic for other packages (render), with an owner.
func WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err := writeAtomic(path, data, mode); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		return os.Chown(path, uid, gid)
	}
	return nil
}
