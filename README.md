# Multi-sensor deception honeypot

A honeypot that records and correlates attacks on SSH, FTP, Telnet, Redis, MariaDB, SMB and HTTP. Logs from every sensor are normalized into one schema, tagged with GeoIP/ASN, Tor status and a threat score, and stored in TimescaleDB. A separate alerter links activity across sensors and sends Telegram alerts.

The web sensor poses as **Neuro by Cyveera**, a made-up ML SaaS, to give attackers something worth probing. All sensors share the same planted credentials and hostnames, so an attacker who follows the trail from the website into the "training cluster" is recorded at every step.

This is my final year project for my Cybersecurity degree at Universiti Utara Malaysia (UUM).

The honeypot ran from 25 May to 27 Jun 2026 and has since been shut down. This repo contains the full source.

> **Results:** 618,099 attack events from 5,655 unique source IPs. SSH (Cowrie) 83.0%, FTP/Telnet/Redis 13.9%, MariaDB 1.8%, HTTP 1.2%.

![Landing page](docs/images/landing.png)

---

## Screenshots

| Login | Customer dashboard |
|---|---|
| ![Login](docs/images/login.png) | ![Dashboard](docs/images/dashboard.png) |

Event counts queried from PostgreSQL on the VPS:

![Captured events](docs/images/capture-evidence.png)

---

## Features

### Sensors
| Sensor | Port(s) | Captures |
|---|---|---|
| **Cowrie** (SSH) | 22 | Logins, every shell command, `wget`/`curl` payloads (stored by SHA-256), full TTY replay |
| **OpenCanary** | 21, 23, 6379 | FTP/Telnet credentials, Redis `AUTH` and commands |
| **MariaDB lure** | 3306 | A real MariaDB with a fake `neuro_prod` schema. Every SQL query is logged |
| **SMB lure** (impacket) | 445 (optional) | Share enumeration, file reads, NTLMv2 hashes in Hashcat 5600 format |
| **Web app** (FastAPI + React) | 443 | Every HTTP request, browser telemetry, SNARE traps (below) |

### Pipeline and alerting
- **log-shipper.** Tails the Cowrie, OpenCanary, MariaDB and SMB logs, normalizes them to one schema and enriches each event with GeoIP/ASN, Tor exit status, a threat score and tags. Writes to TimescaleDB and a Redis stream. If PostgreSQL is down, events spool to disk and replay on reconnect.
- **sentinel.** A separate Telegram alerter that polls PostgreSQL.
  - Cooldown per IP and category, with three HTTP tiers (always / 5 min / 30 min)
  - High-value events skip the cooldown: lure-credential login, malware upload, file exfil, canarytoken fired, NTLMv2 hash, DevTools opened
  - Correlation: the same password used on two sensors, one IP hitting 3+ sensors within an hour, and sessions that reach execution or exfiltration
- **HoneyDash export** (optional). Batches events to an external dashboard ([HoneyDash](https://github.com/aisarmika/HoneyDash), a separate repo by a collaborator).

### Cross-surface kill chain
Planted credentials and hostnames match across every sensor:

```
website recon → /.git/config → support login → cluster node list (IP + SSH hint)
   → SSH into Cowrie → ~/.config/neuro/config.yaml → MariaDB password → MariaDB lure
```

Each session is tagged with a kill-chain stage (recon → initial access → execution → exfiltration). The `attacker_sessions` table tracks event count and sensors hit per IP.

### Web lure
The website exists to look like a real product and lead attackers toward the other sensors.

- **Believable SaaS.** Marketing site, pricing, status page, docs and a full customer portal (runs, models, datasets, pipelines, team, billing, settings). Built as a React 19 SPA.
- **Three-role login.** `customer_user`, `customer_admin` and `cyveera_support`. The support role opens a cross-tenant admin view and is only reachable with credentials found through recon.
- **One deliberate slip.** An exposed `/.git/config` leaks the support credential. A real SaaS makes one or two mistakes, not fifteen, so the rest of the recon surface was trimmed.
- **SNARE traps** (none of them execute anything):
  - SSRF: remote dataset import and webhook test log the exact target URL (IMDS, RFC 1918 ranges)
  - Malware upload: training-script upload saves the file for analysis
  - Lure file exfil: CSV, JSONL Slack logs, model manifest and an ELF stub, all seeded with canarytokens
  - SQLi/XSS detection on login and the contact-sales form, including double URL-encoded payloads
  - Unauthenticated hits on gated endpoints logged as auth-bypass attempts
- **Browser telemetry.** Canvas hash, WebRTC LAN IP, DevTools-open detection, paste and typing patterns, dwell time. Client code uses neutral analytics names so it does not give the honeypot away.
- **Canarytokens.** An AWS key and a DNS token in the lure files fire after exfiltration and expose the attacker's real IP.

---

## Architecture

```
                                Internet
                                   │
     ┌──────────────┬──────────────┼──────────────┬──────────────┐
     │ :443         │ :22          │ :21/23/6379  │ :3306        │ :445
     ▼              ▼              ▼              ▼              ▼
 host nginx       Cowrie       OpenCanary    MariaDB lure     SMB lure
   (TLS)            │              │              │              │
     │              └──────────────┴──────┬───────┴──────────────┘
     ▼                                    │ log files
 OpenResty :8081                          ▼
 (React SPA)                         log-shipper ──► HoneyDash (optional)
     │                                    │
     ▼                                    │
 FastAPI :8080                            │
 (honeypot-api)                           │
     │                                    │
     └──────────────────┬─────────────────┘
                        ▼
          PostgreSQL + TimescaleDB, Redis
                        │
                        ▼
                    sentinel ──► Telegram
```

All services run in Docker Compose, one compose file per module, on a single VPS. The sensors sit on `honeypot-net` (10.10.20.0/24), and their ports are DNAT'd straight to container IPs so the real source IP is kept. PostgreSQL and Redis sit on `data-net`, which has no internet route.

---

## Tech stack

| Layer | Tools |
|---|---|
| Sensors | Cowrie, OpenCanary, MariaDB 11.4, impacket |
| Web backend | Python, FastAPI, Uvicorn |
| Web frontend | React 19, TanStack Router + Query, Tailwind v4, shadcn/ui, Vite, Bun |
| Pipeline | Python (watchdog, psycopg2, redis-py, httpx), MaxMind GeoLite2 |
| Storage | PostgreSQL 16 + TimescaleDB, Redis 7 |
| Edge | nginx (TLS, Let's Encrypt), OpenResty |
| Infra | Docker Compose, nftables, UFW, systemd |

---

## Repository layout

```
deploy/
  module-0-host-bootstrap.sh   Host hardening, Docker, firewall, directory scaffold
  module-1-data-layer/         PostgreSQL/TimescaleDB + Redis, schema
  module-2-cowrie/             SSH honeypot, fake filesystem, fs.pickle patch scripts
  module-3-opencanary/         FTP / Telnet / Redis lures
  module-4-mariadb-lure/       Real MariaDB with a seeded fake schema
  module-5-log-shipper/        log_shipper.py (pipeline) + sentinel.py (alerts)
  module-6-honeypot-api/       FastAPI backend: all routes and traps (legacy Jinja UI kept for reference)
  module-7-nginx/              OpenResty config, cert renewal
  module-8-smb-lure/           impacket SMB share
  module-smtp-lure(rejected)/  Dropped: cover-story mismatch and open-relay risk
  systemd/                     honeypot-dnat.service (nftables DNAT rules)
  DEPLOYMENT.md                Operator guide, module by module
  full-system-test.sh          End-to-end checks
Slapdash-web/                  The web lure (the Neuro site): React SPA, built to dist/ and served by OpenResty
```

---

## Deploying

Each module is deployed and verified on its own, in order 0 → 8. Full steps are in [`deploy/DEPLOYMENT.md`](deploy/DEPLOYMENT.md).

```bash
cd deploy/module-N-*/
cp .env.example .env        # fill in secrets (openssl rand -base64 32)
docker compose up -d
bash verify-module-N.sh
```

Frontend:
```bash
cd Slapdash-web
bun install && bun run build     # copy dist/ to the path OpenResty serves
```

Lure values in this repo are placeholders. Before going live:
- Set `LURE_PASS_USER`, `LURE_PASS_ADMIN` and `LURE_PASS_SUPPORT` in `deploy/module-6-honeypot-api/.env`.
- Register your own tokens at [canarytokens.org](https://canarytokens.org) and swap them in for `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/...EXAMPLEKEY` (AWS key) and `REPLACE_WITH_DNS_CANARYTOKEN` / `REPLACE_WITH_WEB_CANARYTOKEN_URL` (`grep -rn` for them).
- Run Module 0 with your real SSH port: `sudo REAL_SSH_PORT=<port> OPERATOR_USER=<user> bash module-0-host-bootstrap.sh`.

Prerequisites: an Ubuntu VPS with real SSH moved off port 22, MaxMind GeoLite2 City/ASN databases (free account required), and optionally a Telegram bot token, stored as a Docker secret.

Hard-won notes:
- Keep port 22 closed at the provider firewall until Cowrie and its DNAT rule are live.
- Put DNAT rules in a separate nftables table. Rules added to Docker's iptables-managed `nat` table show up in `nft list` but never run.
- Every DNAT rule needs `iif "eth0"`, or it also catches container-to-container traffic.
- UFW `deny (routed)` silently drops all DNAT'd traffic. Set `ufw default allow routed`.
- Rebuild `sentinel` explicitly after changing log-shipper code. Both use the same image.

---

## Safety

- No trap executes attacker input. Trap endpoints return static, pre-written responses, and the SSRF traps never make outbound requests.
- Uploaded and downloaded payloads are stored but never run.
- Containers run on isolated bridges with read-only root filesystems where possible. The data layer has no internet route.
- All credentials and personas in this repo are fake lure data. Real secrets live in `.env` files and Docker secrets, which are not committed.

---

## Disclaimer

For research and education. Cyveera, Neuro, VantaraHealth and every persona here are fictional. Run honeypots only on infrastructure you own, and check local law on capturing traffic.

---

## License

Public domain (Unlicense). See [`LICENSE`](LICENSE).
