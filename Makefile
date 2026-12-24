.PHONY: build build-agent test test-short vet vendor-offline clean

LDFLAGS := -s -w

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/zds-core .

build-agent:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/zds-agent ./cmd/zds-agent

test-short:
	go test -short -count=1 ./...

test:
	go test -count=1 ./...

vet:
	go vet ./...

# Generate a disposable offline vendor tree only when packaging air-gapped releases.
vendor-offline:
	go mod vendor

clean:
	rm -rf dist/ vendor/
