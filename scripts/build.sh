#!/usr/bin/env bash
#
# build.sh — cross-compile the ZDS Core server and agent for all shipping
# targets, stamp the version, and emit SHA256SUMS.
#
# Usage:
#   scripts/build.sh [VERSION]
#
#   VERSION   Optional. Version string stamped into the binaries via ldflags
#             (e.g. v2.0.0). Defaults to "dev".
#
# Notes:
#   - Run from the repo root (or anywhere; the script resolves the repo root
#     from its own location).
#   - Builds are pure Go (CGO_ENABLED=0). No C toolchain required.
#   - Dependencies are vendored, so builds use -mod=vendor implicitly.
#   - Both binaries embed their version in `main.version` (server: root main.go;
#     agent: cmd/zds-agent/main.go), so the same -X main.version flag applies.
#   - Output lands in dist/. The script wipes and recreates dist/ each run.
#
set -euo pipefail

VERSION="${1:-dev}"

# Resolve repo root from this script's location so the build works regardless
# of the caller's working directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

# Build matrix: each entry is "GOOS GOARCH".
TARGETS=(
  "windows amd64"
  "linux amd64"
  "darwin amd64"
  "darwin arm64"
)

# Linker flags: stamp the version and strip debug info / symbol table for
# smaller release binaries.
LDFLAGS="-s -w -X main.version=${VERSION}"

echo "==> Building ZDS Core ${VERSION}"
echo "    repo:    ${REPO_ROOT}"
echo "    output:  ${DIST_DIR}"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

cd "${REPO_ROOT}"

# build_one <component-name> <package-path> <goos> <goarch>
# Produces dist/<name>_<version>_<goos>_<goarch>[.exe]
build_one() {
  local name="$1" pkg="$2" goos="$3" goarch="$4"
  local ext=""
  if [ "${goos}" = "windows" ]; then
    ext=".exe"
  fi
  local out="${DIST_DIR}/${name}_${VERSION}_${goos}_${goarch}${ext}"

  echo "==> ${name} ${goos}/${goarch}"
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
    go build -trimpath -ldflags "${LDFLAGS}" -o "${out}" "${pkg}"
}

for target in "${TARGETS[@]}"; do
  # shellcheck disable=SC2086
  set -- ${target}
  goos="$1"
  goarch="$2"

  # Server / CLI lives in the root package ".".
  build_one "zds-core" "." "${goos}" "${goarch}"
  # Agent lives in ./cmd/zds-agent.
  build_one "zds-agent" "./cmd/zds-agent" "${goos}" "${goarch}"
done

# Generate checksums over every artifact, with paths relative to dist/ so the
# file verifies cleanly from inside that directory.
echo "==> Generating SHA256SUMS"
(
  cd "${DIST_DIR}"
  : > SHA256SUMS
  for f in *; do
    [ "${f}" = "SHA256SUMS" ] && continue
    sha256sum "${f}" >> SHA256SUMS
  done
)

echo "==> Done. Artifacts in ${DIST_DIR}:"
ls -1 "${DIST_DIR}"
