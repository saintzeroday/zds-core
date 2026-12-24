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
  curl -fsSL "${BASE_URL}/zds-core-${OS}-${ARCH}" -o "${INSTALL_DIR}/zds-core"
  chmod +x "${INSTALL_DIR}/zds-core"
  curl -fsSL "${BASE_URL}/zds-agent-${OS}-${ARCH}" -o "${INSTALL_DIR}/zds-agent" 2>/dev/null && chmod +x "${INSTALL_DIR}/zds-agent" || true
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
