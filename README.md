# scheff-secrets

Secrets for a self-hosted [Scheff of Staff](https://github.com/scheff-of-staff/scheff-of-staff):
one encrypted store on the server, and a command to set, generate,
rotate and render secrets without a value ever being shown, printed or
passed on a command line.

**Status:** in development (phase S2 of the
[secrets design](https://github.com/scheff-of-staff/scheff-of-staff/blob/main/docs/secrets.md)).
This release is the scaffold; the store and its commands come next.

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
