# acme-dns-service (secure-acme-dns)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Language / Sprache:** [Deutsch](README.md) · **English**  
> **Version:** [`0.1.1`](VERSION) · **Concept:** [docs/concept.en.md](docs/concept.en.md) · **Security:** [SECURITY.en.md](SECURITY.en.md) · **Changelog:** [CHANGELOG.en.md](CHANGELOG.en.md) · **License:** [Apache-2.0](LICENSE)

A lightweight, fully automated **Let’s Encrypt DNS-01 service with an embedded internal Root CA** for internal operation — shipped as **a single Go binary**:

1. **Authoritative DNS-01 responder** (UDP & TCP port 53, `github.com/miekg/dns`) for your delegated validation zone (e.g. `acme.brz.co.at.`), including `0x20` case preservation, 1-second TXT TTL, and sequential multi-SAN validation.
2. **Automated Let’s Encrypt issuance & renewal** (`golang.org/x/crypto/acme`): generates keys and certificates itself (ECDSA P-256), verifies all SAN CNAMEs, and automatically renews certificates expiring in fewer than 30 days every 6 hours by default.
3. **Embedded internal Root CA & self-signed generator** (`internal/localca`): 10-year ECDSA Root CA under `data_dir/ca/` for internal server certificates, mTLS client certificates (e.g. SeDat), and standalone self-signed certificates.
4. **Bilingual Admin Web UI (DE / EN toggle)** with native **HTTPS/TLS 1.3**, optional **mTLS**, IP allowlist (`allowed_cidrs`), and Basic Auth: overview of all certificates, full multi-SAN CNAME verification, one-click renewal, `fullchain.pem`/`privkey.pem` download, internal CA generator, and live event log.
5. **Webhooks & REST API for your apps:**
   - **Outbound (Service → App):** After every successful issuance/renewal, the service sends a signed `POST` (`X-Signature-256`) containing the certificate and private key to your app webhook URL.
   - **Inbound (App → Service):** Apps and reverse proxies can query, renew, or download PEM files using a `Bearer` token (optionally over mTLS).

---

## Quickstart on Debian 13 (`acme-dns.brz.co.at`)

### 1. Build (on the server or locally for Linux)

```sh
GOTOOLCHAIN=auto make build-linux
# produces: bin/acme-dns-service-linux-amd64
```

### 2. Install / Update (one-command script for Debian 13)

```sh
bash deploy/install-debian13.sh
```

*(Creates the `acmedns` user, `/etc/acme-dns-service/config.json`, `/var/lib/acme-dns-service`, and the systemd unit, generates random values for `api_token` and `ui_pass` on a fresh install, preserves an existing `config.json`, and starts the service immediately. If an existing `config.json` still contains the placeholders from `config.example.json`, the script aborts before changing anything. The service itself also refuses to start with these placeholders.)*

Edit `/etc/acme-dns-service/config.json` (`zone`, `ns_host`, `ns_ip`, `dns_listen`, `api_token`, `ui_user`, `ui_pass`, optionally `tls_enabled`/`tls_require_client_cert`/`allowed_cidrs`), then run `sudo systemctl restart acme-dns-service`. The automatic server certificate (`tls_auto`) picks up changes to `tls_sans`, `ns_host`, or `ns_ip` on this restart.  
Keep `"acme_env": "staging"` for your initial test — then switch to `"production"`.

### 3. Check systemd status & live journal

```sh
sudo systemctl status acme-dns-service
sudo journalctl -u acme-dns-service -f
```

> **Firewall:** Expose **only UDP 53 and TCP 53** publicly. Keep the web UI/API (`http_listen`) internal (`127.0.0.1:8080`, LAN/WireGuard, or behind an internal mTLS reverse proxy such as SeDat).

---

## Issuing Your First Domain (Staging → Production)

1. Configure the BIND delegation for your validation zone once (bump SOA serial + `rndc reload brz.co.at`):
   ```dns
   acme-dns        IN  A   185.44.54.102
   acme            IN  NS  acme-dns.brz.co.at.
   ```
2. Open the Admin Web UI (switch DE/EN in the top-right header).
3. Add a domain (e.g. `app1.brz.co.at`, optionally additional SANs, CNAME label, and webhook URL).
4. Create the displayed CNAME records once in your domain's DNS:
   ```dns
   _acme-challenge.app1.brz.co.at.  CNAME  app1-brz-co-at.acme.brz.co.at.
   ```
5. Click **“Check CNAME”** in the Web UI (verifies primary domain and all SANs) → once OK, click **“Renew”**.
6. Once the staging test succeeds: set `"acme_env": "production"` in `/etc/acme-dns-service/config.json`, run `sudo systemctl restart acme-dns-service`, and click **“Renew”** again — done. Renewals now run fully automatically.

---

## API & Webhooks for Your Apps

All `/api/v1/...` endpoints (except `/api/v1/ca/root.crt`) require `Authorization: Bearer <api_token>` (when `api_token` is configured).

| Method & Path | Purpose |
|---|---|
| `GET /api/v1/certs` | List all domains & status as JSON |
| `POST /api/v1/certs` | Add a new domain (`{"domain":"app1.brz.co.at","sans":[...],"subdomain":"...","webhook_url":"...","webhook_secret":"..."}`) |
| `GET /api/v1/certs/{id}` | Get status of a single domain |
| `PUT /api/v1/certs/{id}` | Update `webhook_url` / `webhook_secret` |
| `DELETE /api/v1/certs/{id}` | Delete a domain |
| `POST /api/v1/certs/{id}/renew` | Trigger renewal (`?sync=1` waits until finished) |
| `GET /api/v1/certs/{id}/fullchain.pem` | Download current certificate chain |
| `GET /api/v1/certs/{id}/privkey.pem` | Download current private key |
| `POST /api/v1/certs/{id}/test-webhook` | Send a test webhook to the app |
| `GET /api/v1/certs/{id}/check-cname` | Verify DNS CNAME for primary domain & all SANs |
| `GET /api/v1/ca/root.crt` | Download internal Root CA (`ca.crt`) |
| `POST /api/v1/ca/issue` | Issue internal CA server or mTLS client certificate (`common_name`, `dns_names`, `ips`, `valid_days`, `is_client`) |
| `POST /api/v1/ca/selfsigned` | Generate a standalone self-signed certificate (`common_name`, `dns_names`, `ips`, `valid_days`) |
| `GET /healthz` | Healthcheck (no auth) |

### Example: Outbound Webhook to Your App

After every renewal, the service sends an HTTP `POST` to your `webhook_url`:

- Header `X-Acme-Event`: `cert.renewed` (or `cert.test`)
- Header `X-Signature-256`: `sha256=<HMAC-SHA256-Hex>` (when `webhook_secret` is configured)
- Body (JSON):
```json
{
  "event": "cert.renewed",
  "id": "app1-brz-co-at",
  "domain": "app1.brz.co.at",
  "serial": "3A1F...",
  "not_before": "2026-12-20T00:00:00Z",
  "not_after": "2027-03-20T00:00:00Z",
  "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...",
  "privkey_pem": "-----BEGIN EC PRIVATE KEY-----\n...",
  "sent_at": "2026-12-20T00:10:00Z"
}
```

---

## SeDat Integration (`sync-sedat-cert.sh`) & Important `CERT_ID` Note

When a reverse proxy such as **SeDat** (e.g. on `kmbhelp`) pulls certificates via `/usr/local/sbin/sync-sedat-cert.sh` from `/api/v1/certs/{id}/fullchain.pem` and `/privkey.pem`:

> **Important (avoid `HTTP 404`):** `CERT_ID` in `/etc/sedat/acme-sync.env` must match the exact **ID (slug)** shown in the dashboard (e.g. `sedat-ppc-at` instead of `ppc-at` if the primary domain was changed or recreated). The endpoint also returns `404` until a certificate has been issued for the entry for the first time. After that it always returns the most recently issued certificate regardless of status (including `renewing` or `error`), even if it has expired. Pull clients should therefore check the expiry date.

You can list all existing `id` values and their status via the API at any time:
```bash
source /etc/sedat/acme-sync.env
curl -sS --resolve "acme-dns.brz.co.at:8080:${ACME_IP}" \
  --cacert /etc/sedat/intern/ca.crt \
  --cert /etc/sedat/intern/client.crt --key /etc/sedat/intern/client.key \
  -H "Authorization: Bearer ${API_TOKEN}" \
  "${ACME_URL}/api/v1/certs" | python3 -m json.tool
```

When changing the primary domain, update `CERT_ID` in `/etc/sedat/acme-sync.env` on `kmbhelp` and run `/usr/local/sbin/sync-sedat-cert.sh` once.
