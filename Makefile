# SPDX-License-Identifier: Apache-2.0

.PHONY: build check race fuzz integration
FUZZTIME ?= 10s

build:
	@test "$$(go env GOVERSION)" = go1.27.5 || { echo "Go 1.27.5 erforderlich (siehe go.mod und SBOM)"; exit 1; }
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o bin/ ./cmd/...
	cd bin && sha256sum secure-acme-cli secure-acme-lab > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt

check: build
	go mod verify
	@test -z "$$(gofmt -l assets.go cmd internal tests)" || { gofmt -l assets.go cmd internal tests; exit 1; }
	go vet -tags integration ./...
	CGO_ENABLED=0 go test ./...
	python3 tests/contracts.py

race:
	CGO_ENABLED=1 go test -race ./...

fuzz:
	CGO_ENABLED=0 go test -run='^$$' -fuzz=FuzzRequest -fuzztime=$(FUZZTIME) ./internal/jsonstrict
	CGO_ENABLED=0 go test -run='^$$' -fuzz=FuzzAnswer -fuzztime=$(FUZZTIME) ./internal/dnswire

# Fixed loopback ports; never run these packages concurrently or from cache.
integration: build
	CGO_ENABLED=0 go test -tags integration -p 1 -count=1 -timeout=4m -v ./internal/consumer ./tests/integration
