package seal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArgsHoldNoSecret(t *testing.T) {
	s := SystemdCreds{Name: "scheff-secrets-server-key"}
	for _, args := range [][]string{s.sealArgs("/x/server-key.cred"), s.unsealArgs("/x/server-key.cred")} {
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "--name=scheff-secrets-server-key") || !strings.Contains(joined, " - ") && !strings.HasSuffix(joined, " -") {
			t.Errorf("args %q: want the name and stdin/stdout (-)", joined)
		}
	}
	if !strings.Contains(strings.Join(s.sealArgs("p"), " "), "--with-key=auto") {
		t.Error("seal should use --with-key=auto (TPM2 when present)")
	}
}

// A stand-in systemd-creds proves the secret goes over stdin/stdout:
// it copies stdin to the file on encrypt and the file to stdout on
// decrypt, and records its own arguments.
func TestSealRoundTripThroughStdin(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.log")
	fake := filepath.Join(dir, "systemd-creds")
	script := "#!/bin/sh\necho \"$@\" >> " + argsLog + "\n" +
		"if [ \"$1\" = encrypt ]; then cat > \"$5\"; else cat \"$3\"; fi\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := SystemdCreds{Name: "k", Bin: fake}
	secret := []byte("AGE-SECRET-KEY-PLANTED-VALUE")
	path := filepath.Join(dir, "server-key.cred")
	if err := s.Seal(secret, path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("sealed file mode %v", fi.Mode().Perm())
	}
	got, err := s.Unseal(path)
	if err != nil || string(got) != string(secret) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	logged, _ := os.ReadFile(argsLog)
	if strings.Contains(string(logged), "PLANTED") {
		t.Error("the secret reached the command line")
	}
}
