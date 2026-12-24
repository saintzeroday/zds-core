#!/usr/bin/env bash
set -euo pipefail

# Clone lab VMs from templates on Proxmox.
# Requires: scripts/lab/.env with Proxmox and template configuration.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

if [[ ! -f "$ENV_FILE" ]]; then
    echo "error: $ENV_FILE not found"
    echo "Copy sample-lab.env.example to .env and fill in your values."
    exit 1
fi

source "$ENV_FILE"

for var in PROXMOX_HOST PROXMOX_NODE PROXMOX_USER PROXMOX_TOKEN_ID PROXMOX_TOKEN_SECRET \
           TEMPLATE_DC TEMPLATE_WS VM_DC01 VM_WS01; do
    if [[ -z "${!var:-}" ]]; then
        echo "error: $var is not set in $ENV_FILE"
        exit 1
    fi
done

PROXMOX_URL="https://${PROXMOX_HOST}:${PROXMOX_PORT:-8006}/api2/json"
AUTH_HEADER="Authorization: PVEAPIToken=${PROXMOX_USER}!${PROXMOX_TOKEN_ID}=${PROXMOX_TOKEN_SECRET}"

clone_vm() {
    local template_id="$1"
    local new_id="$2"
    local name="$3"

    echo "[*] Cloning template $template_id → VM $new_id ($name)..."

    # Check if VM already exists
    if curl -sk -H "$AUTH_HEADER" "$PROXMOX_URL/nodes/$PROXMOX_NODE/qemu/$new_id/status/current" 2>/dev/null | grep -q '"status"'; then
        echo "  [!] VM $new_id already exists — skipping (delete manually to re-clone)"
        return 0
    fi

    curl -sk -X POST -H "$AUTH_HEADER" \
        -d "newid=$new_id&name=$name&full=1" \
        "$PROXMOX_URL/nodes/$PROXMOX_NODE/qemu/$template_id/clone"

    echo "  [+] Clone initiated for $name (VM $new_id)"
}

echo "ZDS Lab — Cloning VMs from templates"
echo "======================================"

clone_vm "$TEMPLATE_DC" "$VM_DC01" "zds-dc01"
clone_vm "$TEMPLATE_WS" "$VM_WS01" "zds-ws01"

if [[ -n "${TEMPLATE_LINUX:-}" && -n "${VM_LINUX01:-}" ]]; then
    clone_vm "$TEMPLATE_LINUX" "$VM_LINUX01" "zds-linux01"
fi

echo ""
echo "Clone tasks submitted. Check Proxmox UI for progress."
echo "After clones complete, run: ./proxmox-start-lab.sh"
