# acme-dns-service (secure-acme-dns)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Version:** [`0.0.13`](VERSION) · **Konzept:** [docs/konzept.md](docs/konzept.md) · **Lizenz:** [Apache-2.0](LICENSE)

Ein einfaches, vollautomatisches **Let’s-Encrypt DNS-01 Service** für den internen Betrieb – bestehend aus **einem einzigen Go-Binary**:

1. **Eigener autoritativer DNS-01 Responder** (UDP & TCP Port 53, `github.com/miekg/dns`) für deine delegierte Validierungszone (z. B. `acme.brz.co.at.`).
2. **Automatische Let’s-Encrypt-Ausstellung & Erneuerung** (`golang.org/x/crypto/acme`): erzeugt Schlüssel und Zertifikate selbst (ECDSA P-256) und erneuert standardmäßig alle 6 Stunden automatisch alles, was in weniger als 30 Tagen abläuft.
3. **Interne Webseite** (`http://127.0.0.1:8080`, optional Basic Auth): Übersicht aller Zertifikate, CNAME-Prüfung, Ein-Klick-Erneuerung, Download von `fullchain.pem`/`privkey.pem` und Live-Protokoll.
4. **Webhooks & REST-API für deine Apps:**
   - **Ausgehend (Service → App):** Nach jeder erfolgreichen Ausstellung/Erneuerung sendet der Dienst einen signierten `POST` (`X-Signature-256`) inkl. Zertifikat & Schlüssel an deine App-Webhook-URL.
   - **Eingehend (App → Service):** Apps können per `Bearer`-Token Zertifikate abfragen, erneuern oder als PEM laden.

---

## Schnellstart auf Debian 13 (`acme-dns.brz.co.at`)

### 1. Bauen (auf dem Server oder lokal für Linux)

```sh
make build-linux
# ergibt: bin/acme-dns-service-linux-amd64
```

### 2. Installieren (Ein-Befehl-Skript für Debian 13)

```sh
bash deploy/install-debian13.sh
```

*(Legt Benutzer `acmedns`, `/etc/acme-dns-service/config.json`, `/var/lib/acme-dns-service` und die systemd-Unit an, überschreibt eine bestehende `config.json` nicht und startet den Dienst direkt.)*

Jetzt `/etc/acme-dns-service/config.json` anpassen (`zone`, `ns_host`, `ns_ip`, `api_token`, `ui_user`, `ui_pass`) und danach `sudo systemctl restart acme-dns-service` ausführen.  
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

1. Interne Webseite öffnen (z. B. per SSH-Tunnel `ssh -L 8080:127.0.0.1:8080 acme-dns.brz.co.at` → `http://127.0.0.1:8080`).
2. Domain eintragen (z. B. `app1.brz.co.at`, optional Webhook-URL).
3. Den angezeigten CNAME einmalig im DNS deiner Domain setzen:
   ```text
   _acme-challenge.app1.brz.co.at.  CNAME  app1-brz-co-at.acme.brz.co.at.
   ```
4. Im Web-UI auf **„CNAME prüfen“** klicken → wenn OK, auf **„Erneuern“** klicken.
5. Wenn der Staging-Test klappt: in `/etc/acme-dns-service/config.json` `"acme_env": "production"` setzen, `sudo systemctl restart acme-dns-service`, erneut auf **„Erneuern“** klicken – fertig. Ab jetzt läuft die Erneuerung vollautomatisch.

---

## API & Webhooks für deine Apps

Alle `/api/v1/...`-Endpunkte erwarten `Authorization: Bearer <api_token>` (sofern `api_token` gesetzt ist).

| Methode & Pfad | Funktion |
|---|---|
| `GET /api/v1/certs` | Alle Domains & Status als JSON |
| `POST /api/v1/certs` | Neue Domain anlegen (`{"domain":"app1.brz.co.at","webhook_url":"...","webhook_secret":"..."}`) |
| `GET /api/v1/certs/{id}` | Status einer Domain |
| `PUT /api/v1/certs/{id}` | `webhook_url` / `webhook_secret` aktualisieren |
| `POST /api/v1/certs/{id}/renew` | Erneuerung anstoßen (`?sync=1` wartet bis fertig) |
| `GET /api/v1/certs/{id}/fullchain.pem` | Aktuelle Zertifikatskette herunterladen |
| `GET /api/v1/certs/{id}/privkey.pem` | Aktuellen privaten Schlüssel herunterladen |
| `POST /api/v1/certs/{id}/test-webhook` | Test-Webhook an die App senden |
| `GET /api/v1/certs/{id}/check-cname` | DNS-CNAME prüfen |
| `GET /api/v1/ca/root.crt` | Interne Root-CA (`ca.crt`) herunterladen |
| `POST /api/v1/ca/issue` | Internes CA-Server- oder mTLS-Client-Zertifikat ausstellen (`common_name`, `dns_names`, `ips`, `valid_days`, `is_client`) |
| `POST /api/v1/ca/selfsigned` | Selbstsigniertes Zertifikat erzeugen (`common_name`, `dns_names`, `ips`, `valid_days`) |
| `GET /healthz` | Healthcheck (ohne Auth) |

### Beispiel: Ausgehender Webhook an deine App

Nach jeder Erneuerung sendet der Dienst einen HTTP-`POST` an deine `webhook_url`:

- Header `X-Acme-Event`: `cert.renewed` (oder `cert.test`)
- Header `X-Signature-256`: `sha256=<HMAC-SHA256-Hex>` (wenn `webhook_secret` gesetzt ist)
- Body (JSON):
```json
{
  "event": "cert.renewed",
  "id": "app1-brz-co-at",
  "domain": "app1.brz.co.at",
  "serial": "3A1F...",
  "not_before": "2026-12-19T00:00:00Z",
  "not_after": "2027-03-19T00:00:00Z",
  "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...",
  "privkey_pem": "-----BEGIN EC PRIVATE KEY-----\n...",
  "sent_at": "2026-12-19T00:10:00Z"
}
```

---

## SeDat-Anbindung (`sync-sedat-cert.sh`) & wichtiger Hinweis zu `CERT_ID`

Wenn ein Reverse Proxy wie **SeDat** (z. B. auf `kmbhelp`) das Zertifikat per Pull-Skript (`/usr/local/sbin/sync-sedat-cert.sh`) über `/api/v1/certs/{id}/fullchain.pem` und `/privkey.pem` abholt:

> **Wichtig (`HTTP 404` vermeiden):** `CERT_ID` in `/etc/sedat/acme-sync.env` muss exakt der **ID (Slug)** des Eintrags im Dashboard entsprechen (z. B. `sedat-ppc-at` statt `ppc-at`, wenn die Hauptdomain geändert oder neu angelegt wurde). Außerdem gibt der Endpunkt `404` zurück, solange der Status noch nicht `valid` ist.

Alle vorhandenen `id`-Werte und deren Status lassen sich jederzeit per API abfragen:
```bash
source /etc/sedat/acme-sync.env
curl -sS --resolve "acme-dns.brz.co.at:8080:${ACME_IP}" \
  --cacert /etc/sedat/intern/ca.crt \
  --cert /etc/sedat/intern/client.crt --key /etc/sedat/intern/client.key \
  -H "Authorization: Bearer ${API_TOKEN}" \
  "${ACME_URL}/api/v1/certs" | python3 -m json.tool
```

Bei einem Wechsel der Hauptdomain auf `kmbhelp` einfach `CERT_ID` in `/etc/sedat/acme-sync.env` anpassen und `/usr/local/sbin/sync-sedat-cert.sh` einmal ausführen.
