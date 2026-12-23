# Concept: acme-dns-service (Internal Let’s Encrypt DNS-01 Service)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Language / Sprache:** [Deutsch](konzept.md) · **English**  
> **Date:** 2026-12-23 · **Version:** `0.1.1` · **Owner:** Wolfgang Preier  
> **Status:** Binding current architecture and operations baseline. All older planning and lab documents (`0.0.1`–`0.0.9`) are **superseded** and remain available only in the [Git history](https://github.com/WPreier/secure-acme-dns/tree/827d5dd57682a5268c0716fdba7cf5f6d2500ed6/docs/archiv).

---

## 1. Goal and Operational Scope

`acme-dns-service` automatically issues and renews TLS certificates via **Let’s Encrypt (ACME DNS-01)** for internal services and apps in the background, and also provides an **embedded internal Root CA** for internal-only certificates and mTLS.

- **Deployment scope:** Purely internal operation on `acme-dns.brz.co.at` (`185.44.54.102` / internal `192.168.36.30`).
- **Explicit non-goals:**
  - Not a public service for third parties, not a commercial product.
  - No CRA, GDPR, or NIS2/NISG compliance interfaces, no `ppc-sealservice`, no SBOM/VEX delivery.
  - No Pebble lab, no secondary failover nameserver, no dynamic DNSSEC on the delegated validation zone.

---

## 2. Architecture (Single Go Binary)

The entire service runs as **a single static Go binary** (`cmd/acme-dns-service`, systemd unit [deploy/acme-dns-service.service](../deploy/acme-dns-service.service)) built on two well-established Go libraries:

- **`github.com/miekg/dns`** for the authoritative DNS-01 responder
- **`golang.org/x/crypto/acme`** for the Let’s Encrypt ACME v2 protocol

### In-Process Components

| Package | Responsibility |
|---|---|
| `internal/config` | Loads JSON configuration (`/etc/acme-dns-service/config.json`) with exact line/column reporting on syntax errors; validates zone, ports, environment (`staging` / `production`), TLS/mTLS, `allowed_cidrs`, and intervals. |
| `internal/dns01` | Authoritative DNS server on **UDP & TCP port 53** exclusively for the delegated validation zone (e.g. `acme.brz.co.at.`). Supports SOA, NS, TXT (`TTL 1 s`), 0x20 case preservation, NXDOMAIN/NODATA, and rejects foreign zones (`REFUSED`) and recursion. |
| `internal/acmeclient` | Manages separate Let’s Encrypt account keys (`account-staging.key`, `account-production.key`), verifies all SAN CNAMEs (`CheckCNAME`), validates multi-SAN orders sequentially with EDNS0/TCP fallback and a `2 s` cache pause (10-minute overall timeout), guarantees TXT cleanup, and checks for due renewals every 6 hours in a background scheduler. |
| `internal/localca` | Embedded 10-year ECDSA P-256 Root CA under `data_dir/ca/` (`ca.crt`, `ca.key`). Automatically issues the service's own HTTPS server certificate (`tls_auto`) as well as internal server, mTLS client (`is_client: true`), and standalone self-signed certificates. |
| `internal/store` | Atomic persistence in `/var/lib/acme-dns-service/state.json` (domains, status, expiry dates, last 100 log lines mirrored to the systemd journal) and certificate files under `certs/<id>/fullchain.pem` (`0644`) and `privkey.pem` (`0600`). |
| `internal/webhook` | Sends an HTTP `POST` (up to 3 attempts with backoff) after every issuance/renewal with optional `HMAC-SHA256` signature (`X-Signature-256`) containing `fullchain_pem` and `privkey_pem` to the configured app webhook URL. |
| `internal/web` | Embedded bilingual Admin Web UI (**DE / EN switchable**, `go:embed`, zero external CDNs) and JSON REST API under `/api/v1/certs/...` and `/api/v1/ca/...` with native TLS 1.3, optional mTLS, CIDR allowlist, and optional proxy HMAC. |

---

## 3. Key and Certificate Model

- **Central key generation:** On every issuance/renewal, the service generates a fresh **ECDSA P-256** key pair and CSR directly.
- **Distribution to apps and proxies:**
  1. **Push:** directly inside the JSON body of the outbound webhook (`fullchain_pem`, `privkey_pem`), or
  2. **Pull:** via `GET /api/v1/certs/{id}/fullchain.pem` and `GET /api/v1/certs/{id}/privkey.pem` (protected by `Authorization: Bearer <api_token>` and optional mTLS).
- **Renewal rule:** Automatic renewal whenever no certificate exists yet or remaining lifetime is `≤ renew_before_days` (default: 30 days), or `≤ L/3` for shorter-lived certificates.

---

## 4. Network and Security Boundaries

1. **Publicly reachable:** Exclusively **UDP 53 and TCP 53** for the delegated DNS-01 zone (`acme.brz.co.at.`).
2. **Internal only:** Web UI and REST API (`http_listen`), protected by TLS 1.3 + mTLS (`tls_require_client_cert: true`), IP allowlist (`allowed_cidrs`), and optionally an internal reverse proxy (e.g. `sedat@intern` on `kmbhelp`).
3. **Access control:**
   - Transport: TLS 1.3 + optional mTLS (client certificate signed by the internal Root CA)
   - Network: `allowed_cidrs` + optional proxy HMAC (`X-Proxy-Time` + `X-Proxy-Signature`)
   - Web UI: HTTP Basic Auth (`ui_user` / `ui_pass`); state-changing requests from foreign websites are rejected (CSRF protection)
   - REST API: `Authorization: Bearer <api_token>`
   - Outbound webhooks: `X-Signature-256: sha256=<HMAC-SHA256>` (`webhook_secret`)
4. **Systemd hardening:** Dedicated unprivileged user `acmedns`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` for port 53, `ProtectSystem=strict`, `NoNewPrivileges=yes`, write access restricted to `/var/lib/acme-dns-service`.

---

## 5. Commissioning Flow (Staging → Production)

1. **DNS delegation:** Delegate `acme.brz.co.at.` via `NS` to `acme-dns.brz.co.at.` (`185.44.54.102`), without a DNSSEC DS record.
2. **Installation:** Set up the binary, `config.json` (starting with `"acme_env": "staging"`), and `acme-dns-service.service` (see [README.en.md](../README.en.md)).
3. **Staging test:** Add the first domain in the Web UI, configure the displayed `_acme-challenge` CNAMEs, click **“Check CNAME”** → **“Renew”** → optionally test webhook.
4. **Switch to production:** Change `"acme_env"` to `"production"` in `config.json`, restart the service, and re-issue the certificate. From then on, the 6-hour scheduler handles renewals automatically.
5. **SeDat sync (`CERT_ID`):** For pull clients like `sync-sedat-cert.sh` (`/etc/sedat/acme-sync.env`), `CERT_ID` must always match the exact `id` (primary domain slug from the dashboard or `GET /api/v1/certs`) — otherwise, or until a certificate has been issued for the first time, the download endpoint returns `HTTP 404`. An existing certificate is returned regardless of status. `deploy/install-debian13.sh` prints a reminder on every update.
