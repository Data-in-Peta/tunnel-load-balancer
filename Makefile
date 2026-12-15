# Organization: Data in Peta
# Author: Arpana Shrivastva
# TunnelLB build. Go is expected in PATH (or ~/.local/go/bin).
export PATH := $(HOME)/.local/go/bin:$(PATH)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
MOD     := github.com/Data-in-Peta/tunnel-load-balancer
LDFLAGS := -s -w -X $(MOD)/server/api.Version=$(VERSION) -X $(MOD)/agent/api.Version=$(VERSION) -X main.version=$(VERSION)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all gui agent-gui build test race vet cross clean vpp-plugin lab-up lab-test lab-down

all: gui agent-gui build

# Server web GUI (embedded into tunnellb-server from server/gui/dist).
gui:
	cd server/gui && npm ci --no-audit --no-fund && npm run build

# Agent GUI (embedded into tunnellb-agent from agent/gui/dist).
agent-gui:
	cd agent/gui && npm ci --no-audit --no-fund && npm run build

build:
	@echo "Data in Peta - TunnelLB build $(VERSION)"
	$(GOBUILD) -o bin/ ./server/cmd/tunnellb-server ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent

test:
	go test -count=1 ./...

race:
	go test -count=1 -race ./...

vet:
	go vet ./...

# Release binaries: server for linux/amd64, agent + CLI for every client platform.
cross:
	@echo "Data in Peta - TunnelLB release build $(VERSION)"
	GOOS=linux   GOARCH=amd64 $(GOBUILD) -o dist/linux-amd64/   ./server/cmd/tunnellb-server ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=linux   GOARCH=arm64 $(GOBUILD) -o dist/linux-arm64/   ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=windows GOARCH=amd64 $(GOBUILD) -o dist/windows-amd64/ ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
	GOOS=windows GOARCH=arm64 $(GOBUILD) -o dist/windows-arm64/ ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent

clean:
	rm -rf bin dist

# ---- fast path (branch 1.0.1, docs/FASTPATH.md) --------------------------------
VPP_PREFIX ?= /usr/local/lib/dip/tunnellb/vpp
PLUGIN_SRC := server/dataplane/plugin/tunnellb

# VPP plugin, built against TLB's own VPP (server/dataplane/libs/install_vpp.sh)
vpp-plugin:
	cmake -S $(PLUGIN_SRC) -B $(PLUGIN_SRC)/build -G Ninja -DCMAKE_PREFIX_PATH=$(VPP_PREFIX) -DCMAKE_BUILD_TYPE=Release
	ninja -C $(PLUGIN_SRC)/build

# Lab without NICs: user, gateway (VPP) and two clients in network namespaces
lab-up: vpp-plugin
	sudo VPP_PREFIX=$(VPP_PREFIX) server/dataplane/lab/lab-m2.sh up
lab-test:
	sudo VPP_PREFIX=$(VPP_PREFIX) server/dataplane/lab/lab-m2.sh test 200
lab-down:
	sudo server/dataplane/lab/lab-m2.sh down
