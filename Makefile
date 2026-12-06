VERSION ?= 0.1.2

.PHONY: build test vet check dist licenses pii-scan

LDFLAGS := -s -w -X main.version=$(VERSION)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/scheff-secrets ./cmd/scheff-secrets

test:
	go test ./...

vet:
	go vet ./...

check: vet test

# Release artefacts: static linux binaries for both platforms and their
# SHA-256 checksums, in dist/. The release workflow runs this on a
# version tag and attaches dist/* to the GitHub release; the hub's
# deploy installs the pinned version only if its checksum matches.
dist:
	rm -rf dist && mkdir -p dist
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" \
			-o dist/scheff-secrets_$(VERSION)_linux_$$arch ./cmd/scheff-secrets || exit 1; \
	done
	cp LICENSE NOTICE THIRD_PARTY_LICENSES.md dist/
	cd dist && sha256sum scheff-secrets_* > SHA256SUMS 2>/dev/null || shasum -a 256 scheff-secrets_* > SHA256SUMS

# The licences of every module linked into the binary, shipped with each
# release (BSD-style licences ask for their notice to travel with the
# binary). CI checks the file is current; run this after a go.mod change.
licenses:
	@{ echo "# Third-party licences"; echo; \
	   echo "scheff-secrets binaries include these modules; each licence below applies to its module."; \
	   for m in $$(go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}@{{.Module.Version}}{{end}}{{end}}' ./cmd/scheff-secrets | sort -u); do \
	     dir=$$(go list -m -f '{{.Dir}}' $${m%@*}); \
	     echo; echo "## $$m"; echo; echo '```'; cat "$$dir/LICENSE"; echo '```'; \
	   done; } > THIRD_PARTY_LICENSES.md

# Personal-data scan: needs your own .pii-patterns (see .pii-patterns.example).
pii-scan:
	python3 scripts/pii_scan.py --summary
