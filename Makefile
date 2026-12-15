# Organization: Data in Peta
# Author: Arpana Shrivastva
# TunnelLB build. Go is expected in PATH (or ~/.local/go/bin).
export PATH := $(HOME)/.local/go/bin:$(PATH)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
MOD     := github.com/Data-in-Peta/tunnel-load-balancer
LDFLAGS := -s -w -X $(MOD)/server/api.Version=$(VERSION) -X $(MOD)/agent/api.Version=$(VERSION) -X main.version=$(VERSION)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all gui agent-gui build test race vet cross clean

all: gui agent-gui build

# Server web GUI (embedded into tunnellb-server from server/gui/dist).
gui:
	cd server/gui && npm ci --no-audit --no-fund && npm run build

# Agent GUI (embedded into tunnellb-agent from agent/gui/dist).
agent-gui:
	cd agent/gui && npm ci --no-audit --no-fund && npm run build

build:
	$(GOBUILD) -o bin/ ./server/cmd/tunnellb-server ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent

test:
	go test -count=1 ./...

race:
	go test -count=1 -race ./...

vet:
	go vet ./...

# Release binaries: server for linux/amd64, agent + CLI for every client platform.
cross:
	GOOS=linux   GOARCH=amd64 $(GOBUILD) -o dist/linux-amd64/   ./server/cmd/tunnellb-server ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=linux   GOARCH=arm64 $(GOBUILD) -o dist/linux-arm64/   ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=windows GOARCH=amd64 $(GOBUILD) -o dist/windows-amd64/ ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=windows GOARCH=arm64 $(GOBUILD) -o dist/windows-arm64/ ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent

clean:
	rm -rf bin dist
