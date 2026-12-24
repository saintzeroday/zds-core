#!/usr/bin/env bash
set -euo pipefail

# Start lab VMs on Proxmox (or local libvirt).

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

# Try Proxmox first, fall back to libvirt
if [[ -f "$ENV_FILE" ]]; then
    source "$ENV_FILE"

    if [[ -n "${PROXMOX_HOST:-}" ]]; then
        PROXMOX_URL="https://${PROXMOX_HOST}:${PROXMOX_PORT:-8006}/api2/json"
        AUTH_HEADER="Authorization: PVEAPIToken=${PROXMOX_USER}!${PROXMOX_TOKEN_ID}=${PROXMOX_TOKEN_SECRET}"

        echo "Starting lab VMs on Proxmox ($PROXMOX_HOST)..."
        for vm_id in "$VM_DC01" "$VM_WS01" ${VM_LINUX01:-}; do
            [[ -z "$vm_id" ]] && continue
            echo "[*] Starting VM $vm_id..."
            curl -sk -X POST -H "$AUTH_HEADER" \
                "$PROXMOX_URL/nodes/$PROXMOX_NODE/qemu/$vm_id/status/start" \
                2>/dev/null && echo "  [+] Started" || echo "  [!] Failed or already running"
        done
        echo ""
        echo "VMs starting. Wait 2-3 minutes for Windows to boot, then run validation."
        exit 0
    fi
fi

# Fallback: libvirt/KVM
if command -v virsh &>/dev/null; then
    echo "Starting lab VMs via libvirt..."
    for vm in zds-dc01 zds-ws01 zds-ws02; do
        echo "[*] Starting $vm..."
        virsh -c qemu:///system start "$vm" 2>/dev/null && echo "  [+] Started" || echo "  [!] Failed or already running"
    done
    echo ""
    echo "Waiting for VMs to boot..."
    sleep 10
    echo "Checking DHCP leases:"
    virsh -c qemu:///system net-dhcp-leases vm-lab 2>/dev/null || echo "(no leases yet — VMs may still be booting)"
    exit 0
fi

echo "error: neither Proxmox .env nor libvirt found"
echo "Start your lab VMs manually, then run the validation script."
exit 1
