// Package seal keeps the store's server key sealed at rest.
//
// SystemdCreds uses systemd-creds: with a TPM2 chip the sealed key only
// opens on this machine, so a copied disk or backup alone can't open
// the store; without one it falls back to the host's root-only key.
// The key travels on stdin and stdout, never as an argument.
package seal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Sealer seals a small secret to a file and opens it again.
type Sealer interface {
	Seal(plaintext []byte, path string) error
	Unseal(path string) ([]byte, error)
}

// SystemdCreds seals with systemd-creds under a credential name.
type SystemdCreds struct {
	Name string // credential name, e.g. "scheff-secrets-server-key"
	Bin  string // systemd-creds; empty means "systemd-creds" on PATH
}

func (s SystemdCreds) bin() string {
	if s.Bin != "" {
		return s.Bin
	}
	return "systemd-creds"
}

// sealArgs and unsealArgs build the command lines. They hold names and
// paths only; the secret goes on stdin or comes back on stdout.
func (s SystemdCreds) sealArgs(path string) []string {
	return []string{"encrypt", "--name=" + s.Name, "--with-key=auto", "-", path}
}

func (s SystemdCreds) unsealArgs(path string) []string {
	return []string{"decrypt", "--name=" + s.Name, path, "-"}
}

// Seal writes plaintext, sealed, to path (mode 0600).
func (s SystemdCreds) Seal(plaintext []byte, path string) error {
	cmd := exec.Command(s.bin(), s.sealArgs(path)...)
	cmd.Stdin = bytes.NewReader(plaintext)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd-creds encrypt: %v: %s", err, firstLine(errb.String()))
	}
	return os.Chmod(path, 0o600)
}

// Unseal opens path and returns the secret.
func (s SystemdCreds) Unseal(path string) ([]byte, error) {
	cmd := exec.Command(s.bin(), s.unsealArgs(path)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := firstLine(errb.String())
		if strings.Contains(strings.ToLower(msg), "permission denied") {
			return nil, errors.New("can't open the server key: run as root (sudo)")
		}
		return nil, fmt.Errorf("systemd-creds decrypt: %v: %s", err, msg)
	}
	return out.Bytes(), nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
