# scheff-secrets

Secrets for a self-hosted [Scheff of Staff](https://github.com/scheff-of-staff/scheff-of-staff):
one encrypted store on the server, and a command to set, generate,
rotate and render secrets without a value ever being shown, printed or
passed on a command line.

**Status:** in use (phase S2 of the
[secrets design](https://github.com/scheff-of-staff/scheff-of-staff/blob/main/docs/secrets.md)).
The hub's deploy installs a pinned release, and the stack reads its
`secrets.env` rendered from the store (S2c). Next: provider keys into
the model gateway (S2d) and guided flows such as connecting a mailbox (S3).

## How it fits

- **The catalog** (`config/secrets.toml` in scheff-of-staff) names
  every secret, what it's for and who uses it. scheff-secrets reads it
  as JSON, produced by the hub's `scripts/secrets_catalog.py`, so the
  catalog has a single parser and validator.
- **The store** is one [age](https://age-encryption.org)-encrypted file
  on the server, encrypted to two keys: a server key sealed with
  `systemd-creds` (tied to the machine's TPM2 chip when it has one) and
  a recovery key the operator keeps offline.
- **The command** runs on the server. The hub's `make secrets…` targets
  call it; the deploy installs a pinned release after checking its
  checksum.

## Commands

Run on the server, as root (the server key is sealed to the machine).
No command prints a value or takes one as an argument: values come
from stdin or a hidden prompt.

| Command | Does |
|---|---|
| `init` | First setup: a sealed server key, a recovery key and an empty store. The recovery key is shown once, in your terminal, and stored nowhere; keep it in a password manager. |
| `status -catalog FILE [-json]` | Every catalog entry: set or missing, its length, when and how it was set; names in the store the catalog doesn't know. Exits 1 if a required secret is missing. `-json` prints the same for scripts (name, entry, set, length, how, when). |
| `set -catalog FILE NAME` | Save a value from stdin or a hidden prompt. Refuses to replace a value marked `rotate = never` (it encrypts something that would stop opening). |
| `delete -catalog FILE [-yes] NAME` | Remove a value whose name the catalog no longer lists (retired or unknown); never a live secret. Asks first (`-yes` without a terminal); the activity log records it. Backups made before keep the old value. |
| `generate -catalog FILE [-replace] NAME` | A random 48-character token for a generated secret; `-replace` rotates it (refused for `rotate = "never"`). |
| `render -catalog FILE -env-out FILE [-many-out FILE] [-owner UID:GID]` | Write `secrets.env` and the per-item file (mode 0600). Every name the stack reads gets a line, `NAME=` when it isn't set, so compose never meets an unset variable. Exits 1 if a required secret is missing. |
| `import -catalog FILE [-replace]` | One-time move: a JSON object of `NAME: value` on stdin. All or nothing on unknown names. |
| `recover` | Open the store with the recovery key, seal a new server key, re-encrypt. |

The store lives in `/opt/scheff-of-staff/secrets` (or `-dir`, or
`$SCHEFF_SECRETS_DIR`): `store.age`, `server-key.cred`, `recovery.pub`
(the public half), `activity.log` (name, action, time, result; never a
value). Values must fit an env file: no whitespace, quotes, `$`,
backslash or control characters.

### The catalog as JSON

```json
{"secrets": [
  {"name": "LITELLM_MASTER_KEY", "vault": "vault_litellm_master_key", "kind": "generated",
   "used_by": ["litellm", "n8n"], "required": "always", "rotate": "simple", "min_length": 16},
  {"name": "INTAKE_*_REFRESH_TOKEN", "kind": "consent", "used_by": ["scheff-intake"], "required": "optional"}
], "retired": ["OLD_NAME"]}
```

`kind` is `generated`, `entered` or `consent`; a `*` in a name stands
for one value per item; `used_by: ["deploy"]` alone keeps a value out
of `secrets.env`.

## Build

```
make check        # vet and test
make build        # bin/scheff-secrets for this machine
make dist         # static linux binaries (amd64, arm64) + SHA256SUMS
```

Releases: a version tag (`v0.1.0`) matching `VERSION` in the Makefile
publishes the binaries and `SHA256SUMS` as a GitHub release.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability, and the
design's [Security section](https://github.com/scheff-of-staff/scheff-of-staff/blob/main/docs/secrets.md#security)
for the model.

## Licence

[Apache License 2.0](LICENSE).
