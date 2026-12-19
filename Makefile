BINARY := acme-dns-service

.PHONY: build build-linux test clean

build:
	CGO_ENABLED=0 go build -o bin/$(BINARY) ./cmd/acme-dns-service

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/$(BINARY)-linux-amd64 ./cmd/acme-dns-service

test:
	CGO_ENABLED=0 go test -v ./...

clean:
	rm -rf bin
