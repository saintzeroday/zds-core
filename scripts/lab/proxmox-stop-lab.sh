#!/usr/bin/env bash
set -euo pipefail

# Gracefully shut down lab VMs. Never destroys VMs.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

if [[ -f "$ENV_FILE" ]]; then
    source "$ENV_FILE"

    if [[ -n "${PROXMOX_HOST:-}" ]]; then
        PROXMOX_URL="https://${PROXMOX_HOST}:${PROXMOX_PORT:-8006}/api2/json"
        AUTH_HEADER="Authorization: PVEAPIToken=${PROXMOX_USER}!${PROXMOX_TOKEN_ID}=${PROXMOX_TOKEN_SECRET}"

        echo "Shutting down lab VMs on Proxmox ($PROXMOX_HOST)..."
        for vm_id in "$VM_DC01" "$VM_WS01" ${VM_LINUX01:-}; do
            [[ -z "$vm_id" ]] && continue
            echo "[*] Shutting down VM $vm_id (ACPI shutdown)..."
            curl -sk -X POST -H "$AUTH_HEADER" \
                "$PROXMOX_URL/nodes/$PROXMOX_NODE/qemu/$vm_id/status/shutdown" \
                2>/dev/null && echo "  [+] Shutdown sent" || echo "  [!] Failed or already stopped"
        done
        echo ""
        echo "VMs shutting down gracefully (ACPI). Check Proxmox UI for status."
        exit 0
    fi
fi

# Fallback: libvirt/KVM
if command -v virsh &>/dev/null; then
    echo "Shutting down lab VMs via libvirt..."
    for vm in zds-dc01 zds-ws01 zds-ws02; do
        echo "[*] Shutting down $vm..."
        virsh -c qemu:///system shutdown "$vm" 2>/dev/null && echo "  [+] Shutdown sent" || echo "  [!] Failed or already stopped"
    done
    exit 0
fi

echo "error: neither Proxmox .env nor libvirt found"
echo "Shut down your lab VMs manually."
exit 1
