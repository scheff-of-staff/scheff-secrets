VERSION ?= 0.1.0

.PHONY: build test vet check dist pii-scan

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
	cd dist && sha256sum scheff-secrets_* > SHA256SUMS 2>/dev/null || shasum -a 256 scheff-secrets_* > SHA256SUMS

# Personal-data scan: needs your own .pii-patterns (see .pii-patterns.example).
pii-scan:
	python3 scripts/pii_scan.py --summary
