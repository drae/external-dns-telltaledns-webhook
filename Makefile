VERSION ?= dev
IMAGE ?= external-dns-telltaledns-webhook:dev
ARCHES ?= amd64 arm64
HOST_ARCH := $(shell go env GOARCH)
BINARIES := $(addprefix dist/webhook-linux-,$(ARCHES))

.PHONY: all test lint binaries image e2e $(BINARIES)

all: lint test

test:
	go test -race ./...

lint:
	golangci-lint run

binaries: $(BINARIES)

# Always handed to go build, which knows best what is out of date.
$(BINARIES): dist/webhook-linux-%:
	CGO_ENABLED=0 GOOS=linux GOARCH=$* go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $@ ./cmd/webhook

image: dist/webhook-linux-$(HOST_ARCH)
	docker build --build-arg TARGETARCH=$(HOST_ARCH) -t $(IMAGE) .

# Runs the real ExternalDNS and the real TelltaleDNS in Docker.
e2e: image
	IMAGE=$(IMAGE) test/e2e/run.sh
