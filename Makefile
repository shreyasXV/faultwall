BINARY  := faultwall
PKG     := ./cmd/faultwall
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= ghcr.io/shreyasxv/faultwall
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: all build install test test-race vet fmt fmt-check lint docker clean help

all: lint test build

## build: compile the faultwall binary into ./faultwall
build:
	CGO_ENABLED=1 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

## install: install faultwall into $GOBIN
install:
	CGO_ENABLED=1 go install -trimpath -ldflags "$(LDFLAGS)" $(PKG)

## test: run all unit tests (tests that need a live Postgres skip themselves)
test:
	go test ./...

## test-race: run all unit tests with the race detector
test-race:
	go test -race ./...

## vet: run go vet
vet:
	go vet ./...

## fmt: format all Go code in place
fmt:
	gofmt -w $$(git ls-files '*.go')

## fmt-check: fail if any Go file is not gofmt-clean
fmt-check:
	@out=$$(gofmt -l $$(git ls-files '*.go')); \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

## lint: gofmt check + go vet
lint: fmt-check vet

## docker: build the container image
docker:
	docker build -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

## clean: remove build output
clean:
	rm -f $(BINARY)
	rm -rf dist

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //'
