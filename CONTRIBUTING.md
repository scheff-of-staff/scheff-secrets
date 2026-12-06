# Contributing

Pull requests are welcome. For anything beyond a small fix, open an
issue first so the approach can be agreed before you write code.
Contributions are under the [Apache License 2.0](LICENSE): by opening
a pull request you agree that your contribution is licensed under it.

scheff-secrets is part of Scheff of Staff and holds every secret the
stack uses. The full rules are in the
[Scheff of Staff contributing guide](https://github.com/scheff-of-staff/scheff-of-staff/blob/main/CONTRIBUTING.md).
The ones that matter most here:

- **A value is never shown.** No command prints, logs or returns a
  secret value, and none takes one as a command-line argument (other
  users can read those in `ps`). Values arrive through a hidden prompt
  or stdin. The only exception is the recovery key, shown once at
  first setup. Tests check this with planted values.
- **Tests first.** Write tests before the code where practical,
  including failure paths and invalid input. Don't weaken a test to
  make code pass.
- **Metadata-only logs.** The activity log records name, action, time
  and result; never a value.
- **No secrets or personal data** in code, tests, examples or commit
  messages. Use fictional examples.
- **Dependencies.** The standard library, plus
  [age](https://age-encryption.org) for encryption and the Go project's
  `golang.org/x` modules it brings (`x/term` for the hidden prompt).
  Anything else needs a strong reason, stated in the pull request, and an
  exact version. After a `go.mod` change, run `make licenses`.

Before you open a pull request:

```
make check
make pii-scan     # needs your own .pii-patterns (see .pii-patterns.example)
```

CI runs `go vet`, `go test`, `govulncheck`, gitleaks and the
personal-data scan on every pull request.

To report a vulnerability, see [SECURITY.md](SECURITY.md).
