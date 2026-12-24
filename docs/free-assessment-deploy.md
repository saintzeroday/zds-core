# Free Assessment — Monday Deploy Guide

Goal: run the free-assessment lead-gen tool on a **cheap VPS**, in front of it your
existing **Cloudflare** setup. Your website stays where it is. Your home machine is
never exposed.

**Shape of it:** one Go binary on a VPS, on a subdomain like `assess.szdsecurity.com`,
proxied through Cloudflare (Cloudflare handles TLS + DDoS, hides the VPS). The binary
serves the landing page, the API, the worker, and sends the emails.

---

## 0. Before you start — gather these

| Need | Where |
|------|-------|
| A VPS | Hetzner CX22 (~$4/mo) or DigitalOcean $6 droplet — Ubuntu 24.04, 1 vCPU / 2 GB |
| Shodan **paid** API key | account.shodan.io → API key |
| SMTP creds (to send mail) | Your mail provider (see §6). Need host, port, user, pass, from-address |
| Domain on Cloudflare | You already have this |
| A strong random string | `openssl rand -hex 32` — this is the dashboard API key |

You will **not** touch your home production machine at all.

---

## 1. Spin up the VPS

1. Create an Ubuntu 24.04 VPS. Add your SSH key during creation.
2. Note its public IPv4 (call it `VPS_IP`).
3. SSH in: `ssh root@VPS_IP`
4. Update + create a non-root service user:

```bash
apt update && apt -y upgrade
adduser --system --group --home /opt/zds zds
mkdir -p /opt/zds/data /opt/zds/tls
chown -R zds:zds /opt/zds
```

---

## 2. Point DNS at it (Cloudflare)

In the Cloudflare dashboard → your domain → **DNS**:

1. Add an **A record**: name `assess`, IPv4 `VPS_IP`, **Proxy status = Proxied (orange cloud)**.
2. SSL/TLS → Overview → set mode to **Full (strict)**.

Your main site (root domain) is untouched. Only the `assess.` subdomain points to the VPS.

---

## 3. Get a TLS cert for the origin (Cloudflare Origin Certificate — free, 15 yr)

Because we use **Full (strict)**, the VPS needs a cert Cloudflare trusts.

1. Cloudflare → SSL/TLS → **Origin Server** → **Create Certificate**.
2. Hostnames: `assess.szdsecurity.com` (and `*.szdsecurity.com` if you want). Leave RSA, 15 years.
3. It gives you a **certificate** and a **private key**. On the VPS:

```bash
# paste the certificate:
nano /opt/zds/tls/cert.pem
# paste the private key:
nano /opt/zds/tls/key.pem
chown zds:zds /opt/zds/tls/*.pem
chmod 600 /opt/zds/tls/key.pem
```

---

## 4. Build the binary (on YOUR machine) and copy it up

The binary is pure Go (SQLite is CGO-free), so it cross-compiles cleanly. From the
`zds-core` repo on your machine:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o zds-core-linux .
scp zds-core-linux root@VPS_IP:/opt/zds/zds-core
```

On the VPS:

```bash
chown zds:zds /opt/zds/zds-core
chmod +x /opt/zds/zds-core
```

---

## 5. The environment file (secrets live here, not in the unit file)

On the VPS, create `/etc/zds-freeassess.env`:

```ini
# Public URL the emails link back to (must match the subdomain, https)
ZDS_FREEASSESS_BASE_URL=https://assess.szdsecurity.com

# Behind Cloudflare's proxy — trust the real visitor IP header
ZDS_TRUST_CLOUDFLARE=true

# Shodan (paid) — the feature stays OFF until this is set
SHODAN_API_KEY=your_shodan_key_here

# Daily hard cap on live Shodan lookups across everyone (credit protection)
ZDS_FREEASSESS_DAILY_SHODAN_BUDGET=500

# Outbound mail (see §6)
ZDS_SMTP_HOST=smtp.yourprovider.com
ZDS_SMTP_PORT=587
ZDS_SMTP_FROM=assessments@szdsecurity.com
ZDS_SMTP_FROM_NAME=ZDS Security
ZDS_SMTP_USER=your_smtp_username
ZDS_SMTP_PASSWORD=your_smtp_password
```

Lock it down:

```bash
chown zds:zds /etc/zds-freeassess.env
chmod 600 /etc/zds-freeassess.env
```

> The feature only turns on when `ZDS_FREEASSESS_BASE_URL`, `SHODAN_API_KEY`,
> `ZDS_SMTP_HOST`, and `ZDS_SMTP_FROM` are all present. Missing any = feature stays dark.

---

## 6. SMTP — how it sends mail

Use a **transactional email provider** (don't run your own mail server). Any of these
give you SMTP host/port/user/pass:

| Provider | Notes |
|----------|-------|
| Amazon SES | Cheapest at scale; verify your domain + the from-address |
| Postmark | Great deliverability, simple |
| Mailgun / SendGrid / Resend (SMTP) | All fine |

Whatever you pick: **verify your sending domain (SPF + DKIM + DMARC)** in their console,
or your confirmation/report emails land in spam. Set the `ZDS_SMTP_*` vars from their
SMTP credentials. Port 587 (STARTTLS) is the default the binary expects.

---

## 7. systemd service (runs it, restarts on crash, starts on boot)

Create `/etc/systemd/system/zds-freeassess.service`:

```ini
[Unit]
Description=ZDS Free Assessment
After=network-online.target
Wants=network-online.target

[Service]
User=zds
Group=zds
WorkingDirectory=/opt/zds
EnvironmentFile=/etc/zds-freeassess.env
# --no-web disables the admin dashboard; --api-key locks the rest of the API.
# The free-assessment endpoints are public by design; everything else needs the key.
ExecStart=/opt/zds/zds-core serve \
  --port 443 \
  --tls --tls-cert /opt/zds/tls/cert.pem --tls-key /opt/zds/tls/key.pem \
  --no-web \
  --api-key ${ZDS_DASHBOARD_KEY}
Restart=on-failure
RestartSec=5
# Let a non-root process bind port 443
AmbientCapabilities=CAP_NET_BIND_SERVICE
# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/zds/data
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Add the dashboard key to the env file too (so `${ZDS_DASHBOARD_KEY}` resolves):

```bash
echo "ZDS_DASHBOARD_KEY=$(openssl rand -hex 32)" >> /etc/zds-freeassess.env
```

> **Why `--no-web` + `--api-key`:** the binary also contains the full ZDS dashboard and
> API. On a public box you do NOT want those exposed. `--no-web` kills the dashboard;
> `--api-key` forces auth on every non-public endpoint. Only the free-assessment routes
> stay open — that's intended.

Start it:

```bash
systemctl daemon-reload
systemctl enable --now zds-freeassess
systemctl status zds-freeassess          # should be active (running)
journalctl -u zds-freeassess -f          # watch the logs
```

You should see: `Free self-serve external assessment enabled (passive-only)`,
`Free assessment: trusting Cloudflare CF-Connecting-IP`, and `Free-assessment worker started`.

---

## 8. Firewall — only let Cloudflare and your SSH in

Since the site is Cloudflare-proxied, the VPS should only accept 443 from Cloudflare's
IPs (so nobody can hit the origin directly and bypass the proxy).

```bash
apt -y install ufw
ufw default deny incoming
ufw default allow outgoing
ufw allow from YOUR_HOME_IP to any port 22 proto tcp   # SSH, ideally your IP only
# Allow 443 only from Cloudflare's ranges:
for cidr in 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 \
  141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 \
  198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22; do
  ufw allow from $cidr to any port 443 proto tcp
done
ufw enable
ufw status numbered
```

(Outbound stays open — the box needs to reach DNS, Shodan, crt.sh, WHOIS, and your SMTP.)

---

## 9. Test it end to end

1. **Landing page:** open `https://assess.szdsecurity.com/free-assessment` in a browser.
   You should see the ZDS form.
2. **Submit** your own domain + an email you control. You get a **confirmation email**.
3. **Click the confirm link.** A minute later the **report email** arrives (HTML + PDF).
4. Watch `journalctl -u zds-freeassess -f` — you'll see `submitted`, `confirmed`,
   `delivered`, and the posture score.
5. If mail doesn't arrive: check the SMTP vars and your provider's domain verification
   (SPF/DKIM). The logs print the exact send error.

---

## 10. Hook it to your real site

Two options — pick one:

- **Easiest:** on your Cloudflare site, make the "Free Assessment" button link to
  `https://assess.szdsecurity.com/free-assessment`. Done.
- **Embedded:** copy the form from the landing page onto your own page and point its
  `fetch()` at `https://assess.szdsecurity.com/api/v1/free-assessment`. (Cross-origin —
  if you do this, tell me and I'll add the CORS header for your domain.)

---

## 11. Day-to-day ops

| Task | Command |
|------|---------|
| Watch logs | `journalctl -u zds-freeassess -f` |
| Restart | `systemctl restart zds-freeassess` |
| Update the binary | rebuild, `scp` to `/opt/zds/zds-core`, `systemctl restart zds-freeassess` |
| Change a setting | edit `/etc/zds-freeassess.env`, then restart |
| DB location | `/opt/zds/data` (SQLite) — back this up if you care about the leads |
| Shodan spend | capped at `ZDS_FREEASSESS_DAILY_SHODAN_BUDGET`/day; cache means repeat domains cost 0 |

Reports + raw recon data auto-purge after 30 days; the lead (email/domain/consent) is kept.

---

## Checklist (tear-off)

- [ ] VPS created, `zds` user + `/opt/zds` dirs
- [ ] `assess` A record → VPS IP, **Proxied**
- [ ] Cloudflare SSL mode = **Full (strict)**
- [ ] Origin cert + key in `/opt/zds/tls/`
- [ ] Binary built (`GOOS=linux`), copied to `/opt/zds/zds-core`
- [ ] `/etc/zds-freeassess.env` filled in + `chmod 600`
- [ ] SMTP provider domain verified (SPF/DKIM/DMARC)
- [ ] systemd unit installed, `enable --now`, status = running
- [ ] `ufw` locked to Cloudflare + your SSH
- [ ] End-to-end test: submit → confirm → report received
- [ ] Button on your site points at the subdomain

---

## Notes / gotchas

- **This box is separate** from any internal ZDS you run to scan your own lab/clients.
  It's a lead-gen appliance; its only job is the free assessment. Don't co-locate.
- **Passive-only is guaranteed in code** — the box reaches out to DNS/Shodan/crt.sh/WHOIS,
  never to the visitor's website. It cannot scan or harm a stranger's site (audited).
- **Rate limits work behind Cloudflare** because of `ZDS_TRUST_CLOUDFLARE=true` — the box
  reads the real visitor IP from Cloudflare's header, but only trusts it when the request
  actually came from a Cloudflare edge (so it can't be spoofed).
- If Cloudflare ever changes its IP ranges, update both the `ufw` list (§8) and
  `api/cloudflare.go`, then rebuild.
