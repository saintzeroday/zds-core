# ZDS Core v2.0 Production Test Plan

## What This Is
Step-by-step instructions to test ZDS Core against real Windows/AD infrastructure.
Follow each step exactly. Report results back to SaintBot for verification.

---

## Phase 0: Lab Environment Setup

### What You Have
- Fedora host with libvirt/KVM
- ISOs at `~/projects/vms/LAB ISO's/Server/` and `Workstation/`
- Server 2022: `en-us_windows_server_2022_x64_dvd_620d7eac.iso`
- Server 2025: `en-us_windows_server_2025_updated_dec_2024_x64_dvd_b146c3af.iso`
- Win 10 Enterprise: `en-us_windows_10_business_editions_version_22h2_updated_oct_2025_x64_dvd_d2eef4b0.iso`
- Fedora cloud image: `~/projects/vms/images/Fedora-Cloud-Base-Generic-43.qcow2`
- VM automation repo: `~/projects/vms/`

### What You Need
- virtio-win drivers (for disk/network during Windows install)
- 2 Windows qcow2 base images (DC + workstation)

### Lab Architecture
| VM | Role | IP | OS | Purpose |
|----|------|-----|-----|---------|
| dc01 | Domain Controller | 10.10.10.20 | Server 2022 | AD DS, DNS, LDAP, Kerberos |
| ws01 | Domain Workstation | 10.10.10.30 | Win 10 Enterprise | Domain-joined member |
| linux01 | Scanner Host | 10.10.10.10 | Fedora 43 | Runs ZDS Core + nmap |

---

### Step 0.1: Download virtio-win drivers
```bash
sudo dnf install virtio-win
# Drivers ISO will be at: /usr/share/virtio-win/virtio-win.iso
# If that doesn't work:
wget -O ~/projects/vms/images/virtio-win.iso \
  https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso
```
- Report: "virtio-win ready" or error

### Step 0.2: Create base storage directory
```bash
sudo mkdir -p /var/lib/libvirt/images/base
sudo chown qemu:qemu /var/lib/libvirt/images/base
```

### Step 0.3: Build Windows Server 2022 base image (DC)
```bash
sudo virt-install \
  --name ws2022-base \
  --ram 4096 --vcpus 4 \
  --os-variant win2k22 \
  --disk path=/var/lib/libvirt/images/base/windows-server-2022.qcow2,size=40,bus=virtio \
  --cdrom "$HOME/projects/vms/LAB ISO's/Server/en-us_windows_server_2022_x64_dvd_620d7eac.iso" \
  --disk path=/usr/share/virtio-win/virtio-win.iso,device=cdrom \
  --network network=default,model=virtio \
  --graphics spice \
  --video qxl
```

**During Windows install:**
1. Click "Load driver" when it can't find disks
2. Browse to virtio CD > `viostor\2k22\amd64` > load the storage driver
3. Also load `NetKVM\2k22\amd64` (network driver)
4. Select "Windows Server 2022 Standard (Desktop Experience)"
5. Install to the virtio disk
6. Set Administrator password (write it down — you'll need it for every test)

**After install completes — run these in an elevated PowerShell:**
```powershell
# Enable WinRM
winrm quickconfig -force
winrm set winrm/config/service/auth '@{Basic="true"}'
winrm set winrm/config/service '@{AllowUnencrypted="true"}'

# Enable remote PS
Enable-PSRemoting -Force

# Open firewall for WinRM
netsh advfirewall firewall add rule name="WinRM" dir=in action=allow protocol=TCP localport=5985

# Install virtio guest agent (optional but nice)
# Browse to virtio CD > guest-agent > qemu-ga-x86_64.msi > install

# Shut down (DO NOT sysprep — we want to clone as-is)
shutdown /s /t 0
```

7. After VM is off: `sudo virsh undefine ws2022-base`
   (This removes the VM definition but keeps the qcow2 image)

- Report: "Server 2022 base image ready at /var/lib/libvirt/images/base/windows-server-2022.qcow2"

### Step 0.4: Build Windows 10 base image (Workstation)
```bash
sudo virt-install \
  --name win10-base \
  --ram 4096 --vcpus 4 \
  --os-variant win10 \
  --disk path=/var/lib/libvirt/images/base/windows-10-enterprise.qcow2,size=40,bus=virtio \
  --cdrom "$HOME/projects/vms/LAB ISO's/Workstation/en-us_windows_10_business_editions_version_22h2_updated_oct_2025_x64_dvd_d2eef4b0.iso" \
  --disk path=/usr/share/virtio-win/virtio-win.iso,device=cdrom \
  --network network=default,model=virtio \
  --graphics spice \
  --video qxl
```

**Same install process as Server 2022:**
1. Load virtio drivers (`viostor\w10\amd64` + `NetKVM\w10\amd64`)
2. Select "Windows 10 Enterprise"
3. Set up local admin account (skip Microsoft account)
4. Run the same WinRM PowerShell commands from Step 0.3
5. Shut down, undefine: `sudo virsh undefine win10-base`

- Report: "Win 10 base image ready at /var/lib/libvirt/images/base/windows-10-enterprise.qcow2"

### Step 0.5: Tell me both base images are ready
- Report: "both base images ready" and I'll update vms Terraform for 3 VMs (dc01, ws01, linux01)

### Step 0.6: Deploy the lab
After I update Terraform:
```bash
cd ~/projects/vms/terraform
make init
make plan
make apply
```
- Report: output of `make apply`

### Step 0.7: Promote dc01 to Domain Controller
RDP or console into dc01 (10.10.10.20). Run in elevated PowerShell:
```powershell
# Install AD DS role
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools

# Promote to DC
Install-ADDSForest `
  -DomainName "zdslab.local" `
  -DomainNetBIOSName "ZDSLAB" `
  -SafeModeAdministratorPassword (ConvertTo-SecureString "YourSafeModePass!" -AsPlainText -Force) `
  -InstallDns `
  -Force

# Server will reboot automatically
```

**After reboot, log back in as ZDSLAB\Administrator and run:**
```powershell
# Create test OU structure
New-ADOrganizationalUnit -Name "ZDS-Servers" -Path "DC=zdslab,DC=local"
New-ADOrganizationalUnit -Name "ZDS-Workstations" -Path "DC=zdslab,DC=local"
New-ADOrganizationalUnit -Name "ZDS-Users" -Path "DC=zdslab,DC=local"
New-ADOrganizationalUnit -Name "ZDS-ServiceAccounts" -Path "DC=zdslab,DC=local"

# Create test users
$pass = ConvertTo-SecureString "TestPass123!" -AsPlainText -Force
New-ADUser -Name "John Smith" -SamAccountName "jsmith" -UserPrincipalName "jsmith@zdslab.local" -Path "OU=ZDS-Users,DC=zdslab,DC=local" -AccountPassword $pass -Enabled $true
New-ADUser -Name "Jane Admin" -SamAccountName "jadmin" -UserPrincipalName "jadmin@zdslab.local" -Path "OU=ZDS-Users,DC=zdslab,DC=local" -AccountPassword $pass -Enabled $true
New-ADUser -Name "SVC Scanner" -SamAccountName "svc-scanner" -UserPrincipalName "svc-scanner@zdslab.local" -Path "OU=ZDS-ServiceAccounts,DC=zdslab,DC=local" -AccountPassword $pass -Enabled $true -PasswordNeverExpires $true

# Add jadmin to Domain Admins
Add-ADGroupMember -Identity "Domain Admins" -Members "jadmin"

# Create a test group
New-ADGroup -Name "ZDS-SOC-Analysts" -GroupScope Global -Path "OU=ZDS-Users,DC=zdslab,DC=local"
Add-ADGroupMember -Identity "ZDS-SOC-Analysts" -Members "jsmith"

# Verify
Get-ADUser -Filter * | Select-Object Name, SamAccountName, Enabled
Get-ADOrganizationalUnit -Filter * | Select-Object Name
```
- Report: paste output of the two Get-AD commands

### Step 0.8: Join ws01 to the domain
RDP or console into ws01 (10.10.10.30). Run in elevated PowerShell:
```powershell
# Set DNS to DC
Set-DnsClientServerAddress -InterfaceAlias "Ethernet*" -ServerAddresses 10.10.10.20

# Test DNS resolution
nslookup zdslab.local

# Join domain
Add-Computer -DomainName "zdslab.local" -Credential (Get-Credential) -Restart
# Use ZDSLAB\Administrator when prompted
```

**After reboot:**
```powershell
# Verify domain join
(Get-WmiObject Win32_ComputerSystem).Domain
# Should output: zdslab.local

# Re-enable WinRM (domain join may reset it)
winrm quickconfig -force
winrm set winrm/config/service/auth '@{Basic="true"}'
winrm set winrm/config/service '@{AllowUnencrypted="true"}'
```
- Report: paste output of the Domain check + "WinRM re-enabled"

### Step 0.9: Verify connectivity from linux01
```bash
# From your Fedora host (linux01)
ping -c 2 10.10.10.20   # dc01
ping -c 2 10.10.10.30   # ws01

# Test WinRM is reachable
curl -s http://10.10.10.20:5985/wsman 2>&1 | head -5
curl -s http://10.10.10.30:5985/wsman 2>&1 | head -5
```
- Report: paste output (pings succeed + WinRM responds)

---

## Phase 1: Build + Deploy ZDS Core

### Step 1.1: Build the binary on linux01
```bash
# On your Fedora host (or linux01)
cd ~/projects/zds-core
go build -o zds-core .
```
- Report: "binary built" or error output

### Step 1.2: Verify clean start
```bash
./zds-core --help
```
- Report: paste the help output (I want to verify all commands show up)

---

## Phase 2: Network Discovery (Internal)

### Step 2.1: Discover hosts on the lab network
```bash
./zds-core internal discover --target 10.10.10.0/24
```
- **What I'm looking for:** It should find dc01 (10.10.10.20), ws01 (10.10.10.30), and your host (10.10.10.1 or .10)
- Report: paste the full output

### Step 2.2: Port scan the DC
```bash
./zds-core internal scan --target 10.10.10.20 --ports 22,53,80,88,135,139,389,443,445,636,3268,3269,3389,5985,5986,9200
```
- **What I'm looking for:** Ports 53 (DNS), 88 (Kerberos), 389 (LDAP), 445 (SMB), 636 (LDAPS), 3389 (RDP), 5985 (WinRM) should be open
- Report: paste the full output

### Step 2.3: Port scan the workstation
```bash
./zds-core internal scan --target 10.10.10.30 --ports 135,139,445,3389,5985,5986
```
- **What I'm looking for:** 445 (SMB), 3389 (RDP), 5985 (WinRM) should be open
- Report: paste the full output

---

## Phase 3: Windows Enrichment (WinRM)

### Step 3.1: Enrich the DC
```bash
./zds-core internal enrich --target 10.10.10.20 \
  --user 'YOURLAB\Administrator' --password 'YourPassword' \
  --insecure
```
- **What I'm looking for:** OS version, domain name, hostname, installed software list
- Report: paste the full output (redact your password obviously)

### Step 3.2: Enrich the workstation
```bash
./zds-core internal enrich --target 10.10.10.30 \
  --user 'YOURLAB\Administrator' --password 'YourPassword' \
  --insecure
```
- Report: paste the full output

---

## Phase 4: AD Scanner (SaintKnight)

### Step 4.1: Run AD security scan
```bash
./zds-core ad scan \
  --server 10.10.10.20 \
  --user 'YOURLAB\Administrator' \
  --password 'YourPassword' \
  --insecure
```
- **What I'm looking for:**
  - Overall score (0-100)
  - Category scores (account, kerberos, delegation, GPO, infrastructure, ADCS)
  - Specific findings (default Administrator active, weak password policies, etc.)
  - A fresh DC will have many findings — that's expected and correct
- Report: paste the full output

---

## Phase 5: Vulnerability Pipeline

### Step 5.1: Sync vuln data
```bash
./zds-core vuln sync-kev
./zds-core vuln sync-epss
./zds-core vuln correlate
```
- **What I'm looking for:** KEV and EPSS data downloads, correlation runs
- Report: paste output of each (or just success/fail + counts)

### Step 5.2: EOL check
```bash
./zds-core eol sync
./zds-core eol report --bod
```
- **What I'm looking for:** Any EOL software found on DC or workstation
- Report: paste the EOL report output

---

## Phase 6: Reports

### Step 6.1: Summary report
```bash
./zds-core report summary --json
```
- Report: paste the JSON

### Step 6.2: Asset report
```bash
./zds-core report assets --json
```
- Report: paste the JSON

### Step 6.3: Findings report
```bash
./zds-core report findings --json
```
- Report: paste the JSON (or first 50 lines if huge)

### Step 6.4: Compliance report
```bash
./zds-core report compliance --json
```
- Report: paste the JSON

### Step 6.5: PDF report
```bash
./zds-core report pdf --output zds-report.pdf
```
- Report: "PDF generated, X pages" or error

---

## Phase 7: Full Pipeline (Single Command)

### Step 7.1: Run the full pipeline against DC
```bash
./zds-core pipeline --context internal --target 10.10.10.20 \
  --ports 22,53,80,88,135,139,389,443,445,636,3268,3389,5985 \
  --user 'YOURLAB\Administrator' --password 'YourPassword' \
  --insecure
```
- **What I'm looking for:** Discovery + scan + enrich all in one shot
- Report: paste the full output

---

## Phase 8: REST API + Dashboard

### Step 8.1: Start the server
```bash
./zds-core serve --port 8080 --api-key test-key-change-me
```
- Report: "server started on :8080" or error

### Step 8.2: Test API (from another terminal)
```bash
# Health check
curl -s http://localhost:8080/api/v1/health | jq .

# Assets
curl -s -H "X-API-Key: test-key-change-me" http://localhost:8080/api/v1/assets | jq .

# Findings
curl -s -H "X-API-Key: test-key-change-me" http://localhost:8080/api/v1/findings | jq .

# Reports
curl -s -H "X-API-Key: test-key-change-me" http://localhost:8080/api/v1/reports/summary | jq .
```
- Report: paste each response (or just first/last + "all returned data")

### Step 8.3: Test dashboard
- Open browser to `http://localhost:8080/`
- Click through each page: Dashboard, Assets, Findings, Scans, AD Results, EDR, Patches, Reports, Attack Paths, Audit Log, Incidents, Workflows, EASM, ITDR, Threat Intel, Integrations
- Report: "all pages load" or list which ones error/blank

---

## Phase 9: Export Formats

### Step 9.1: SBOM
```bash
./zds-core export sbom --output zds-sbom.json
```
- Report: "SBOM generated, X components" or error

### Step 9.2: OSCAL
```bash
./zds-core export oscal --output zds-oscal.json --framework nist-171 --type all
```
- Report: "OSCAL generated" or error

---

## Phase 10: New Features (Incident, Workflow, EASM, etc.)

### Step 10.1: Audit log
```bash
./zds-core audit list
./zds-core audit summary
```
- Report: paste output (should show actions from previous scans)

### Step 10.2: Attack path analysis
```bash
./zds-core attackpath analyze
./zds-core attackpath list
./zds-core attackpath tier0
```
- Report: paste output (needs assets in DB from earlier scans)

### Step 10.3: Create an incident
```bash
./zds-core incident create --title "Test incident" --severity high --category unauthorized_access
./zds-core incident list
./zds-core incident update --id 1 --status investigating
./zds-core incident timeline --id 1
./zds-core incident playbooks
```
- Report: paste output of each

### Step 10.4: Workflow
```bash
./zds-core workflow templates
./zds-core workflow create --name "Test workflow" --trigger manual
./zds-core workflow list
./zds-core workflow run --id 1
./zds-core workflow executions
```
- Report: paste output of each

### Step 10.5: EASM discovery
```bash
./zds-core easm discover --domain yourlab.local
./zds-core easm assets
./zds-core easm stats
```
- Report: paste output

### Step 10.6: Threat intel
```bash
./zds-core threatintel add-feed --name "test-feed" --type csv --url "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/1.txt"
./zds-core threatintel feeds
./zds-core threatintel poll --once
./zds-core threatintel stats
```
- Report: paste output

### Step 10.7: ITDR (needs AD events)
```bash
./zds-core itdr events
./zds-core itdr alerts
```
- Report: paste output (may be empty without Wazuh feeding events)

### Step 10.8: Integration test
```bash
./zds-core integration add --name "test-webhook" --provider webhook --config url=https://httpbin.org/post
./zds-core integration list
./zds-core integration send --id 1 --title "ZDS Test Alert" --severity high
```
- Report: paste output

---

## Phase 11: Backup + Integrity

### Step 11.1: Backup
```bash
./zds-core backup create --scan-id 1 --key testkey123
./zds-core backup verify --key testkey123
```
- Report: paste output

### Step 11.2: Verify scan integrity
```bash
./zds-core verify --scan-id 1
```
- Report: paste output

---

## What to Report Back

After each phase, tell me:
1. **What worked** (paste output)
2. **What broke** (paste error)
3. **What looked wrong** (unexpected results, missing data, weird formatting)

I'll analyze the output, identify bugs, and fix them. We iterate until every phase passes clean.

---

## Success Criteria

ZDS Core v2.0 is production-ready when:
- [ ] Discovery finds all hosts on the network
- [ ] Port scan identifies correct services on DC + workstation
- [ ] WinRM enrichment pulls OS, domain, software from both machines
- [ ] AD scan returns score + findings against real DC
- [ ] Vuln pipeline syncs KEV/EPSS and correlates
- [ ] All report formats generate valid output (JSON, PDF)
- [ ] Full pipeline runs end-to-end in one command
- [ ] REST API returns correct data for all endpoints
- [ ] Dashboard loads all 24 pages without errors
- [ ] SBOM and OSCAL exports are valid
- [ ] Incident/workflow/EASM/threatintel commands work
- [ ] Backup + integrity verification passes
- [ ] No crashes, no panics, no data corruption
