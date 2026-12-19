# acme-dns-service (secure-acme-dns)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Version:** [`0.0.11`](VERSION) · **Konzept:** [docs/konzept.md](docs/konzept.md) · **Lizenz:** [Apache-2.0](LICENSE)

Ein einfaches, vollautomatisches **Let’s-Encrypt DNS-01 Service** für den internen Betrieb – bestehend aus **einem einzigen Go-Binary**:

1. **Eigener autoritativer DNS-01 Responder** (UDP & TCP Port 53, `github.com/miekg/dns`) für deine delegierte Validierungszone (z. B. `acme.wmd.at.`).
2. **Automatische Let’s-Encrypt-Ausstellung & Erneuerung** (`golang.org/x/crypto/acme`): erzeugt Schlüssel und Zertifikate selbst (ECDSA P-256) und erneuert standardmäßig alle 6 Stunden automatisch alles, was in weniger als 30 Tagen abläuft.
3. **Interne Webseite** (`http://127.0.0.1:8080`, optional Basic Auth): Übersicht aller Zertifikate, CNAME-Prüfung, Ein-Klick-Erneuerung, Download von `fullchain.pem`/`privkey.pem` und Live-Protokoll.
4. **Webhooks & REST-API für deine Apps:**
   - **Ausgehend (Service → App):** Nach jeder erfolgreichen Ausstellung/Erneuerung sendet der Dienst einen signierten `POST` (`X-Signature-256`) inkl. Zertifikat & Schlüssel an deine App-Webhook-URL.
   - **Eingehend (App → Service):** Apps können per `Bearer`-Token Zertifikate abfragen, erneuern oder als PEM laden.

---

## Schnellstart auf Debian 13 (`acme-dns.wmd.at`)

### 1. Bauen (auf dem Server oder lokal für Linux)

```sh
make build-linux
# ergibt: bin/acme-dns-service-linux-amd64
```

### 2. Installieren

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin acmedns
sudo install -m 0755 bin/acme-dns-service-linux-amd64 /usr/local/bin/acme-dns-service
sudo mkdir -p /etc/acme-dns-service /var/lib/acme-dns-service
sudo chown acmedns:acmedns /var/lib/acme-dns-service
sudo cp config.example.json /etc/acme-dns-service/config.json
sudo chown root:acmedns /etc/acme-dns-service/config.json
sudo chmod 0640 /etc/acme-dns-service/config.json
```

Jetzt `/etc/acme-dns-service/config.json` anpassen (`zone`, `ns_host`, `ns_ip`, `api_token`, `ui_user`, `ui_pass`).  
Zum ersten Test `"acme_env": "staging"` stehen lassen – danach auf `"production"` umstellen.

### 3. Systemd-Dienst aktivieren

```sh
sudo cp deploy/acme-dns-service.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now acme-dns-service
sudo journalctl -u acme-dns-service -f
```

> **Firewall:** Nur **UDP 53** und **TCP 53** öffentlich freigeben. Die Webseite/API (`http_listen`) bleibt auf `127.0.0.1:8080` (oder deiner internen WireGuard/LAN-IP).

---

## Erste Domain ausstellen (Staging → Produktion)

1. Interne Webseite öffnen (z. B. per SSH-Tunnel `ssh -L 8080:127.0.0.1:8080 acme-dns.wmd.at` → `http://127.0.0.1:8080`).
2. Domain eintragen (z. B. `app1.wmd.at`, optional Webhook-URL).
3. Den angezeigten CNAME einmalig im DNS deiner Domain setzen:
   ```text
   _acme-challenge.app1.wmd.at.  CNAME  app1-wmd-at.acme.wmd.at.
   ```
4. Im Web-UI auf **„CNAME prüfen“** klicken → wenn OK, auf **„Erneuern“** klicken.
5. Wenn der Staging-Test klappt: in `/etc/acme-dns-service/config.json` `"acme_env": "production"` setzen, `sudo systemctl restart acme-dns-service`, erneut auf **„Erneuern“** klicken – fertig. Ab jetzt läuft die Erneuerung vollautomatisch.

---

## API & Webhooks für deine Apps

Alle `/api/v1/...`-Endpunkte erwarten `Authorization: Bearer <api_token>` (sofern `api_token` gesetzt ist).

| Methode & Pfad | Funktion |
|---|---|
| `GET /api/v1/certs` | Alle Domains & Status als JSON |
| `POST /api/v1/certs` | Neue Domain anlegen (`{"domain":"app1.wmd.at","webhook_url":"...","webhook_secret":"..."}`) |
| `GET /api/v1/certs/{id}` | Status einer Domain |
| `POST /api/v1/certs/{id}/renew` | Erneuerung anstoßen (`?sync=1` wartet bis fertig) |
| `GET /api/v1/certs/{id}/fullchain.pem` | Aktuelle Zertifikatskette herunterladen |
| `GET /api/v1/certs/{id}/privkey.pem` | Aktuellen privaten Schlüssel herunterladen |
| `POST /api/v1/certs/{id}/test-webhook` | Test-Webhook an die App senden |
| `GET /api/v1/certs/{id}/check-cname` | DNS-CNAME prüfen |
| `GET /healthz` | Healthcheck (ohne Auth) |

### Beispiel: Ausgehender Webhook an deine App

Nach jeder Erneuerung sendet der Dienst einen HTTP-`POST` an deine `webhook_url`:

- Header `X-Acme-Event`: `cert.renewed` (oder `cert.test`)
- Header `X-Signature-256`: `sha256=<HMAC-SHA256-Hex>` (wenn `webhook_secret` gesetzt ist)
- Body (JSON):
```json
{
  "event": "cert.renewed",
  "id": "app1-wmd-at",
  "domain": "app1.wmd.at",
  "serial": "3A1F...",
  "not_before": "2026-12-19T00:00:00Z",
  "not_after": "2027-03-19T00:00:00Z",
  "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...",
  "privkey_pem": "-----BEGIN EC PRIVATE KEY-----\n...",
  "sent_at": "2026-12-19T00:10:00Z"
}
```
