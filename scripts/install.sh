#!/usr/bin/env bash
# All-in-one macOS & Linux installer for ZDS Core (zds-core + zds-agent + optional nmap).
set -euo pipefail

REPO="${ZDS_REPO:-saintzeroday/zds-core}"
VERSION="${ZDS_VERSION:-latest}"
INSTALL_DIR="${ZDS_INSTALL_DIR:-/usr/local/bin}"
SKIP_NMAP="${ZDS_SKIP_NMAP:-0}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "[!] Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

echo "[*] Installing ZDS Core for ${OS}/${ARCH}..."
mkdir -p "$INSTALL_DIR" 2>/dev/null || INSTALL_DIR="$HOME/.local/bin"
mkdir -p "$INSTALL_DIR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
if [ -x "${SCRIPT_DIR}/../zds-core" ]; then
  cp "${SCRIPT_DIR}/../zds-core" "${INSTALL_DIR}/zds-core"
  chmod +x "${INSTALL_DIR}/zds-core"
  echo "[+] Installed local zds-core -> ${INSTALL_DIR}/zds-core"
else
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  verify_sha256() {
    local file="$1"
    local name="$2"
    local expected actual
    expected="$(grep -E "[[:space:]]${name}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n1)"
    if [ -z "$expected" ]; then
      echo "[!] Refusing install: ${name} missing from SHA256SUMS.txt" >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
      echo "[!] sha256sum or shasum is required to verify release integrity" >&2
      exit 1
    fi
    if [ "$actual" != "$expected" ]; then
      echo "[!] SHA-256 mismatch for ${name}: expected ${expected}, got ${actual}" >&2
      exit 1
    fi
    echo "[+] Verified SHA-256 for ${name}"
  }

  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

  CORE_ASSET="zds-core-${OS}-${ARCH}"
  curl -fsSL "${BASE_URL}/${CORE_ASSET}" -o "${TMP_DIR}/${CORE_ASSET}"
  verify_sha256 "${TMP_DIR}/${CORE_ASSET}" "${CORE_ASSET}"
  install -m 0755 "${TMP_DIR}/${CORE_ASSET}" "${INSTALL_DIR}/zds-core"

  AGENT_ASSET="zds-agent-${OS}-${ARCH}"
  if curl -fsSL "${BASE_URL}/${AGENT_ASSET}" -o "${TMP_DIR}/${AGENT_ASSET}" 2>/dev/null; then
    verify_sha256 "${TMP_DIR}/${AGENT_ASSET}" "${AGENT_ASSET}"
    install -m 0755 "${TMP_DIR}/${AGENT_ASSET}" "${INSTALL_DIR}/zds-agent"
  fi
fi

if [ "$SKIP_NMAP" != "1" ] && ! command -v nmap >/dev/null 2>&1; then
  echo "[*] Installing optional nmap package for deeper OS fingerprinting..."
  if [ "$OS" = "darwin" ] && command -v brew >/dev/null 2>&1; then
    brew install nmap || true
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y -qq nmap || true
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y -q nmap || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache nmap || true
  else
    echo "[i] Package manager not detected — ZDS Core will use its built-in pure-Go network scanner automatically."
  fi
fi

echo ""
echo "[+] ZDS Core installed to ${INSTALL_DIR}/zds-core"
echo "    Start dashboard:  zds-core serve"
echo "    Show API key:     zds-core apikey show"
echo "    Health check:     zds-core doctor"
