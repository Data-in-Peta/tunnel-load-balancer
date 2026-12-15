#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# TLB offline build: build the server and agent without internet access, and
# package them as self-contained bundles that install without internet.
#
#   build/offline_build.sh fetch    (online, once) cache the Go toolchain, Go
#                                    modules and npm packages in build/offline-cache/
#   build/offline_build.sh source   fetch + one tarball with the sources and the
#                                    cache, to carry to an air-gapped build host
#   build/offline_build.sh [build]  (offline) build GUIs, binaries for every
#                                    platform and the install bundles in dist/
#   build/offline_build.sh check    build inside a network namespace with no
#                                    network at all, to prove nothing is downloaded
#
# Needs on the build host: bash, tar, gzip, zip (or python3) and Node.js 20+ (npm).
# Go is not needed: the toolchain pinned in go.mod is taken from the cache.
#
# Output (dist/):
#   tlb-server-<v>-linux-{amd64,arm64}.tar.gz   server, CLI, agent, installer, docs
#   tlb-agent-<v>-linux-{amd64,arm64}.tar.gz    agent, CLI, installer, docs
#   tlb-agent-<v>-windows-{amd64,arm64}.zip     agent, CLI, sample config, steps
#   tlb-fastpath-<v>-linux-amd64.tar.gz         DPDK + VPP + tunnellb plugin (build/fastpath_bundle.sh)
#   tlb-{server,agent}-full-<v>-linux-amd64.tar.gz  server/agent bundle + fastpath/: one install.sh
#                                                installs both; the fast path is then set in the GUI
#   (the fast-path bundles are built when this host has TunnelLB's VPP installed)
#   SHA256SUMS
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${ROOT}/build/offline-cache"
DIST="${ROOT}/dist"
MOD=github.com/Data-in-Peta/tunnel-load-balancer
cd "${ROOT}"

log() { echo "[offline] $*"; }
die() { echo "[offline] ERROR: $*" >&2; exit 1; }

version() {
  if [ -f "${ROOT}/VERSION" ]; then cat "${ROOT}/VERSION"
  else git -C "${ROOT}" describe --tags --always --dirty 2>/dev/null || echo dev; fi
}

# The Go toolchain go.mod asks for (toolchain line, else go line).
want_go() {
  local t
  t=$(sed -n 's/^toolchain go\([0-9.]*\).*/\1/p' go.mod)
  [ -n "$t" ] || t=$(sed -n 's/^go \([0-9.]*\).*/\1/p' go.mod)
  echo "$t"
}

host_goarch() {
  case "$(uname -m)" in x86_64) echo amd64 ;; aarch64|arm64) echo arm64 ;; *) die "unsupported CPU $(uname -m)" ;; esac
}

# Path of the cached toolchain's go binary.
cached_go() {
  echo "${CACHE}/gomod/golang.org/toolchain@v0.0.1-go$(want_go).linux-$(host_goarch)/bin/go"
}

# ---- fetch (online) ------------------------------------------------------------------
fetch() {
  local go_bin
  go_bin=$(command -v go || true)
  if [ -z "${go_bin}" ] && [ -x "${HOME}/.local/go/bin/go" ]; then go_bin="${HOME}/.local/go/bin/go"; fi
  [ -n "${go_bin}" ] || die "fetch needs some Go (1.21+) to download the pinned toolchain"
  command -v npm >/dev/null || die "fetch needs npm (Node.js 20+)"
  mkdir -p "${CACHE}/gomod" "${CACHE}/npm"
  # -modcacherw: Go makes the module cache read-only by default, which stops
  # plain rm -rf of the repository and of unpacked source tarballs
  export GOMODCACHE="${CACHE}/gomod" GOFLAGS="-mod=readonly -modcacherw" GOTOOLCHAIN=auto
  log "Go toolchain go$(want_go) and modules -> ${CACHE}/gomod"
  "${go_bin}" version                      # downloads the pinned toolchain into GOMODCACHE
  "${go_bin}" mod download all
  # cross builds need nothing else: the toolchain builds every GOOS/GOARCH
  [ -x "$(cached_go)" ] || die "toolchain not in the cache: $(cached_go)"
  log "npm packages -> ${CACHE}/npm"
  for g in server/gui agent/gui; do
    (cd "${g}" && npm ci --no-audit --no-fund --cache "${CACHE}/npm" --prefer-online >/dev/null)
  done
  du -sh "${CACHE}" | sed 's/^/[offline] cache size: /'
}

# ---- source tarball for an air-gapped host ----------------------------------------------
source_bundle() {
  local v out tmp
  fetch
  v=$(version)
  out="${DIST}/tlb-offline-source-${v}.tar.gz"
  tmp=$(mktemp -d)
  trap 'chmod -R u+w "${tmp}" 2>/dev/null; rm -rf "${tmp}"' RETURN
  mkdir -p "${DIST}" "${tmp}/tlb-${v}"
  if git -C "${ROOT}" rev-parse >/dev/null 2>&1; then
    git -C "${ROOT}" archive HEAD | tar -x -C "${tmp}/tlb-${v}"
    [ -z "$(git -C "${ROOT}" status --porcelain)" ] || log "WARNING: uncommitted changes are not in the source tarball"
  else
    tar -C "${ROOT}" --exclude=./dist --exclude=./build/offline-cache --exclude=node_modules -cf - . | tar -x -C "${tmp}/tlb-${v}"
  fi
  echo "${v}" > "${tmp}/tlb-${v}/VERSION"
  mkdir -p "${tmp}/tlb-${v}/build"
  cp -a "${CACHE}" "${tmp}/tlb-${v}/build/offline-cache"
  chmod -R u+w "${tmp}/tlb-${v}/build/offline-cache"
  tar -C "${tmp}" -czf "${out}" "tlb-${v}"
  log "source + cache: ${out} ($(du -h "${out}" | cut -f1))"
  log "on the build host:  tar xzf $(basename "${out}") && cd tlb-${v} && build/offline_build.sh"
}

# ---- offline build -------------------------------------------------------------------------
build() {
  local v go_bin ldflags
  v=$(version)
  go_bin=$(cached_go)
  [ -x "${go_bin}" ] || die "no cached Go toolchain at ${go_bin}; run '$0 fetch' online first"
  [ -d "${CACHE}/npm" ] || die "no npm cache; run '$0 fetch' online first"
  command -v npm >/dev/null || die "Node.js 20+ (npm) is required"

  # Nothing may be downloaded from here on.
  # (module hashes are still checked against go.sum; GOSUMDB is only for new modules)
  export GOMODCACHE="${CACHE}/gomod" GOPROXY=off GOFLAGS="-mod=readonly -modcacherw" GOTOOLCHAIN=local \
         GOSUMDB=off GOCACHE="${CACHE}/gobuild" CGO_ENABLED=0
  export npm_config_offline=true npm_config_cache="${CACHE}/npm" npm_config_audit=false \
         npm_config_fund=false npm_config_update_notifier=false
  log "Data in Peta - TunnelLB offline build"
  log "version ${v}, $("${go_bin}" version), node $(node --version)"

  log "web GUIs (npm --offline)"
  for g in server/gui agent/gui; do
    # (TAR_ENTRY_ERROR: npm cannot restore file owners inside `check`'s user namespace; harmless)
    (cd "${g}" && npm ci --offline 2> >(grep -v TAR_ENTRY_ERROR >&2) >/dev/null && npm run build >/dev/null)
  done

  ldflags="-s -w -X ${MOD}/server/api.Version=${v} -X ${MOD}/agent/api.Version=${v} -X main.version=${v}"
  rm -rf "${DIST}/stage"
  mkdir -p "${DIST}/stage"
  local plat os arch ext out
  for plat in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
    os=${plat%/*}; arch=${plat#*/}; ext=; [ "$os" = windows ] && ext=.exe
    out="${DIST}/stage/bin-${os}-${arch}"
    mkdir -p "${out}"
    log "binaries ${os}/${arch}"
    if [ "$os" = linux ]; then
      GOOS=$os GOARCH=$arch "${go_bin}" build -trimpath -ldflags "${ldflags}" -o "${out}/" \
        ./server/cmd/tunnellb-server ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
    else
      GOOS=$os GOARCH=$arch "${go_bin}" build -trimpath -ldflags "${ldflags}" -o "${out}/" \
        ./server/cmd/tunnellb ./agent/cmd/tunnellb-agent
    fi
  done

  rm -f "${DIST}"/tlb-server-*.tar.gz "${DIST}"/tlb-agent-*.tar.gz "${DIST}"/tlb-agent-*.zip \
        "${DIST}"/tlb-fastpath-*.tar.gz* "${DIST}/SHA256SUMS"
  for arch in amd64 arm64; do
    package_server "${v}" "${arch}"
    package_agent_linux "${v}" "${arch}"
    package_agent_windows "${v}" "${arch}"
  done
  if [ -x /usr/local/lib/dip/tunnellb/vpp/bin/vpp ]; then
    log "fast path (DPDK/VPP from this host)"
    bash "${ROOT}/build/fastpath_bundle.sh" "${v}"
    package_full server "${v}"
    package_full agent "${v}"
  else
    log "no TunnelLB VPP on this host: fast-path bundles skipped (server/dataplane/libs/install_vpp.sh)"
  fi
  rm -rf "${DIST}/stage"
  (cd "${DIST}" && sha256sum tlb-*.tar.gz tlb-agent-*.zip > SHA256SUMS)
  log "done:"
  (cd "${DIST}" && ls -lh tlb-* SHA256SUMS | awk '{print "  " $5 "\t" $9}')
}

docs() { # $1 = target dir
  mkdir -p "$1/docs"
  cp README.md "$1/"
  cp docs/USER_MANUAL.md docs/ARCHITECTURE.md "$1/docs/"
}

package_server() { # version arch
  local v=$1 arch=$2 d="${DIST}/stage/tlb-server-$1-linux-$2"
  mkdir -p "${d}/bin" "${d}/server/deploy"
  cp "${DIST}/stage/bin-linux-${arch}/"* "${d}/bin/"
  cp common/deploy/tlb-set-gui-admin-password "${d}/bin/"
  cp -r server/deploy/install_server.sh server/deploy/server.yaml server/deploy/systemd \
        server/deploy/setup_logdb.sh server/deploy/install_clickhouse.sh "${d}/server/deploy/"
  docs "${d}"
  echo "${v}" > "${d}/VERSION"
  cat > "${d}/install.sh" <<'EOF'
#!/bin/bash
# TLB server: install or upgrade (no internet needed). Run as root.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
bash "${HERE}/server/deploy/install_server.sh" "${HERE}/bin"
# full bundle: the fast path (DPDK/VPP); switched on in the GUI, Settings > Fast path
[ -d "${HERE}/fastpath" ] && bash "${HERE}/fastpath/install_fastpath.sh"
exit 0
EOF
  chmod +x "${d}/install.sh"
  tar -C "${DIST}/stage" -czf "${DIST}/tlb-server-${v}-linux-${arch}.tar.gz" "$(basename "${d}")"
}

# package_full server|agent version: the amd64 bundle plus the fast path.
package_full() {
  local kind=$1 v=$2 src d
  src="${DIST}/stage/tlb-${kind}-${v}-linux-amd64"
  d="${DIST}/stage/tlb-${kind}-full-${v}-linux-amd64"
  [ -d "${src}" ] || die "missing stage ${src}"
  rm -rf "${d}"; cp -a "${src}" "${d}"
  mkdir -p "${d}/fastpath"
  tar -xzf "${DIST}/tlb-fastpath-${v}-linux-amd64.tar.gz" -C "${d}/fastpath" --strip-components=1
  tar -C "${DIST}/stage" -czf "${DIST}/tlb-${kind}-full-${v}-linux-amd64.tar.gz" "$(basename "${d}")"
}

package_agent_linux() { # version arch
  local v=$1 arch=$2 d="${DIST}/stage/tlb-agent-$1-linux-$2"
  mkdir -p "${d}/bin" "${d}/agent/deploy"
  cp "${DIST}/stage/bin-linux-${arch}/tunnellb-agent" "${DIST}/stage/bin-linux-${arch}/tunnellb" "${d}/bin/"
  cp common/deploy/tlb-set-gui-admin-password "${d}/bin/"
  cp -r agent/deploy/install_agent.sh agent/deploy/agent.yaml agent/deploy/systemd "${d}/agent/deploy/"
  docs "${d}"
  echo "${v}" > "${d}/VERSION"
  cat > "${d}/install.sh" <<'EOF'
#!/bin/bash
# TLB agent: install or upgrade (no internet needed). Run as root.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
bash "${HERE}/agent/deploy/install_agent.sh" "${HERE}/bin"
# full bundle: the fast path (DPDK/VPP); switched on in the GUI, Settings > Fast path
[ -d "${HERE}/fastpath" ] && bash "${HERE}/fastpath/install_fastpath.sh"
exit 0
EOF
  chmod +x "${d}/install.sh"
  tar -C "${DIST}/stage" -czf "${DIST}/tlb-agent-${v}-linux-${arch}.tar.gz" "$(basename "${d}")"
}

package_agent_windows() { # version arch
  local v=$1 arch=$2 d="${DIST}/stage/tlb-agent-$1-windows-$2" zipf
  mkdir -p "${d}"
  cp "${DIST}/stage/bin-windows-${arch}/tunnellb-agent.exe" "${DIST}/stage/bin-windows-${arch}/tunnellb.exe" "${d}/"
  cp common/deploy/tlb-set-gui-admin-password.cmd "${d}/"
  sed 's#/var/lib/tunnellb-agent#C:\\ProgramData\\TunnelLB\\agent#' agent/deploy/agent.yaml > "${d}/agent.yaml"
  docs "${d}"
  echo "${v}" > "${d}/VERSION"
  cat > "${d}/INSTALL.txt" <<'EOF'
TLB agent for Windows - install without internet (elevated Command Prompt):

  mkdir "%ProgramData%\TunnelLB"
  copy agent.yaml "%ProgramData%\TunnelLB\agent.yaml"
  tunnellb-agent.exe service-install
  tunnellb-agent.exe service-start
  tunnellb-agent.exe join -server <server>:7443 -server-name primary
    (prints a pairing code; the server administrator approves it under Requests)

The service runs as LocalService and restarts on failure. Agent GUI:
https://<this machine>:11111/ (admin / 12345678, change at first sign-in;
tlb-set-gui-admin-password.cmd sets it from an elevated prompt).
Upgrade: service-stop, replace the .exe files, service-start.
See docs\USER_MANUAL.md.
EOF
  zipf="${DIST}/tlb-agent-${v}-windows-${arch}.zip"
  if command -v zip >/dev/null; then
    (cd "${DIST}/stage" && zip -qr "${zipf}" "$(basename "${d}")")
  else
    python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1][:-4], 'zip', sys.argv[2], sys.argv[3])" \
      "${zipf}" "${DIST}/stage" "$(basename "${d}")"
  fi
}

# ---- prove it: build with no network at all ---------------------------------------------
check() {
  command -v unshare >/dev/null || die "unshare (util-linux) is required for check"
  log "building inside a network namespace without any network"
  unshare --user --map-root-user --net bash -c '
    ip link set lo up 2>/dev/null || true
    if getent hosts proxy.golang.org >/dev/null 2>&1 && timeout 3 bash -c "exec 3<>/dev/tcp/proxy.golang.org/443" 2>/dev/null; then
      echo "[offline] ERROR: network still reachable"; exit 1
    fi
    exec "$0" build' "$0"
}

case "${1:-build}" in
  fetch) fetch ;;
  source) source_bundle ;;
  build) build ;;
  check) check ;;
  *) sed -n '2,25p' "$0"; exit 2 ;;
esac
