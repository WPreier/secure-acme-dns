# acme-dns-service (secure-acme-dns)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Sprache / Language:** **Deutsch** · [English](README.en.md)  
> **Version:** [`0.1.1`](VERSION) · **Konzept:** [docs/konzept.md](docs/konzept.md) · **Sicherheit:** [SECURITY.md](SECURITY.md) · **Changelog:** [CHANGELOG.md](CHANGELOG.md) · **Lizenz:** [Apache-2.0](LICENSE)

Ein schlanker, vollautomatischer **Let’s-Encrypt DNS-01 Dienst mit eingebauter interner Root-CA** für den internen Betrieb – bestehend aus **einem einzigen Go-Binary**:

1. **Eigener autoritativer DNS-01 Responder** (UDP & TCP Port 53, `github.com/miekg/dns`) für deine delegierte Validierungszone (z. B. `acme.brz.co.at.`), inklusive `0x20`-Case-Preservation, 1-Sekunden-TXT-TTL und sequentieller Multi-SAN-Validierung.
2. **Automatische Let’s-Encrypt-Ausstellung & Erneuerung** (`golang.org/x/crypto/acme`): erzeugt Schlüssel und Zertifikate selbst (ECDSA P-256), prüft alle SAN-CNAMEs und erneuert standardmäßig alle 6 Stunden automatisch alles, was in weniger als 30 Tagen abläuft.
3. **Eingebaute interne Root-CA & Self-Signed-Generator** (`internal/localca`): 10-Jahres-ECDSA-Root-CA unter `data_dir/ca/` für interne Serverzertifikate, mTLS-Client-Zertifikate (z. B. SeDat) und selbstsignierte Zertifikate.
4. **Zweisprachige Admin-Webseite (DE / EN umschaltbar)** mit nativem **HTTPS/TLS 1.3**, optionalem **mTLS**, IP-Allowlist (`allowed_cidrs`) und Basic Auth: Übersicht aller Zertifikate, vollständige Multi-SAN-CNAME-Prüfung, Ein-Klick-Erneuerung, Download von `fullchain.pem`/`privkey.pem`, interner CA-Generator und Live-Protokoll.
5. **Webhooks & REST-API für deine Apps:**
   - **Ausgehend (Service → App):** Nach jeder erfolgreichen Ausstellung/Erneuerung sendet der Dienst einen signierten `POST` (`X-Signature-256`) inkl. Zertifikat & Schlüssel an deine App-Webhook-URL.
   - **Eingehend (App → Service):** Apps und Reverse Proxies können per `Bearer`-Token (optional über mTLS) Zertifikate abfragen, erneuern oder als PEM laden.

---

## Schnellstart auf Debian 13 (`acme-dns.brz.co.at`)

### 1. Bauen (auf dem Server oder lokal für Linux)

```sh
GOTOOLCHAIN=auto make build-linux
# ergibt: bin/acme-dns-service-linux-amd64
```

### 2. Installieren / Aktualisieren (Ein-Befehl-Skript für Debian 13)

```sh
bash deploy/install-debian13.sh
```

*(Legt Benutzer `acmedns`, `/etc/acme-dns-service/config.json`, `/var/lib/acme-dns-service` und die systemd-Unit an, erzeugt bei einer Neuinstallation zufällige Werte für `api_token` und `ui_pass`, überschreibt eine bestehende `config.json` nicht und startet den Dienst direkt. Enthält eine bestehende `config.json` noch die Platzhalter aus `config.example.json`, bricht das Skript ab, bevor es etwas ändert. Auch der Dienst selbst startet mit diesen Platzhaltern nicht.)*

Jetzt `/etc/acme-dns-service/config.json` anpassen (`zone`, `ns_host`, `ns_ip`, `dns_listen`, `api_token`, `ui_user`, `ui_pass`, optional `tls_enabled`/`tls_require_client_cert`/`allowed_cidrs`) und danach `sudo systemctl restart acme-dns-service` ausführen. Geänderte `tls_sans`, `ns_host` oder `ns_ip` übernimmt das automatische Serverzertifikat (`tls_auto`) bei diesem Neustart.  
Zum ersten Test `"acme_env": "staging"` stehen lassen – danach auf `"production"` umstellen.

### 3. Systemd-Status & Live-Protokoll prüfen

```sh
sudo systemctl status acme-dns-service
sudo journalctl -u acme-dns-service -f
```

> **Firewall:** Nur **UDP 53** und **TCP 53** öffentlich freigeben. Die Webseite/API (`http_listen`) bleibt intern (`127.0.0.1:8080`, LAN/WireGuard oder per mTLS hinter einem internen Reverse Proxy wie SeDat).

---

## Erste Domain ausstellen (Staging → Produktion)

1. BIND-Delegation für die Validierungszone einmalig setzen (SOA-Serial erhöhen + `rndc reload brz.co.at`):
   ```dns
   acme-dns        IN  A   185.44.54.102
   acme            IN  NS  acme-dns.brz.co.at.
   ```
2. Admin-Webseite öffnen (DE/EN oben rechts umschaltbar).
3. Domain eintragen (z. B. `app1.brz.co.at`, optional zusätzliche SANs, CNAME-Label und Webhook-URL).
4. Die angezeigten CNAME-Einträge einmalig im DNS deiner Domain setzen:
   ```dns
   _acme-challenge.app1.brz.co.at.  CNAME  app1-brz-co-at.acme.brz.co.at.
   ```
5. Im Web-UI auf **„CNAME prüfen“** klicken (prüft Hauptdomain und alle SANs) → wenn OK, auf **„Erneuern“** klicken.
6. Wenn der Staging-Test klappt: in `/etc/acme-dns-service/config.json` `"acme_env": "production"` setzen, `sudo systemctl restart acme-dns-service`, erneut auf **„Erneuern“** klicken – fertig. Ab jetzt läuft die Erneuerung vollautomatisch.

---

## API & Webhooks für deine Apps

Alle `/api/v1/...`-Endpunkte (außer `/api/v1/ca/root.crt`) erwarten `Authorization: Bearer <api_token>` (sofern `api_token` gesetzt ist).

| Methode & Pfad | Funktion |
|---|---|
| `GET /api/v1/certs` | Alle Domains & Status als JSON |
| `POST /api/v1/certs` | Neue Domain anlegen (`{"domain":"app1.brz.co.at","sans":[...],"subdomain":"...","webhook_url":"...","webhook_secret":"..."}`) |
| `GET /api/v1/certs/{id}` | Status einer Domain |
| `PUT /api/v1/certs/{id}` | `webhook_url` / `webhook_secret` aktualisieren |
| `DELETE /api/v1/certs/{id}` | Domain entfernen |
| `POST /api/v1/certs/{id}/renew` | Erneuerung anstoßen (`?sync=1` wartet bis fertig) |
| `GET /api/v1/certs/{id}/fullchain.pem` | Aktuelle Zertifikatskette herunterladen |
| `GET /api/v1/certs/{id}/privkey.pem` | Aktuellen privaten Schlüssel herunterladen |
| `POST /api/v1/certs/{id}/test-webhook` | Test-Webhook an die App senden |
| `GET /api/v1/certs/{id}/check-cname` | DNS-CNAME für Hauptdomain & alle SANs prüfen |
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
  "not_before": "2026-12-20T00:00:00Z",
  "not_after": "2027-03-20T00:00:00Z",
  "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...",
  "privkey_pem": "-----BEGIN EC PRIVATE KEY-----\n...",
  "sent_at": "2026-12-20T00:10:00Z"
}
```

---

## SeDat-Anbindung (`sync-sedat-cert.sh`) & wichtiger Hinweis zu `CERT_ID`

Wenn ein Reverse Proxy wie **SeDat** (z. B. auf `kmbhelp`) das Zertifikat per Pull-Skript (`/usr/local/sbin/sync-sedat-cert.sh`) über `/api/v1/certs/{id}/fullchain.pem` und `/privkey.pem` abholt:

> **Wichtig (`HTTP 404` vermeiden):** `CERT_ID` in `/etc/sedat/acme-sync.env` muss exakt der **ID (Slug)** des Eintrags im Dashboard entsprechen (z. B. `sedat-ppc-at` statt `ppc-at`, wenn die Hauptdomain geändert oder neu angelegt wurde). Außerdem gibt der Endpunkt `404` zurück, solange für den Eintrag noch nie ein Zertifikat ausgestellt wurde. Danach liefert er unabhängig vom Status (auch bei `renewing` oder `error`) immer das zuletzt ausgestellte Zertifikat, selbst wenn es abgelaufen ist. Pull-Clients sollten deshalb das Ablaufdatum prüfen.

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
