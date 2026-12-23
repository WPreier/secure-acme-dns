BINARY := acme-dns-service

.PHONY: build build-linux test test-race clean

build:
	CGO_ENABLED=0 go build -o bin/$(BINARY) ./cmd/acme-dns-service

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/$(BINARY)-linux-amd64 ./cmd/acme-dns-service

test:
	CGO_ENABLED=0 go test -v ./...

# Same check as CI; needs a C compiler.
test-race:
	CGO_ENABLED=1 go test -race ./...

clean:
	rm -rf bin
