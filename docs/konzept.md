# Konzept: acme-dns-service (Interner Let’s-Encrypt DNS-01 Dienst)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Stand:** 19.12.2026 · **Version:** `0.0.11` · **Verantwortlich:** Wolfgang Preier  
**Status:** Verbindliche aktuelle Architektur- und Betriebsgrundlage. Alle älteren Planungs- und Labor-Dokumente (`0.0.1`–`0.0.9`) liegen in [docs/archiv/](archiv/README.md) und sind **abgelöst**.

---

## 1. Ziel und Betriebsrahmen

`acme-dns-service` stellt vollautomatisch TLS-Zertifikate über **Let’s Encrypt (ACME DNS-01)** für interne Dienste und Apps aus und erneuert sie im Hintergrund, ohne täglichen manuellen Eingriff.

- **Einsatzbereich:** Rein interner Eigenbetrieb auf `acme-dns.brz.co.at` (`185.44.54.102`).
- **Bewusste Abgrenzung (Nicht-Ziele):**
  - Kein öffentlicher Dienst für Dritte, kein kommerzielles Produkt.
  - Keine CRA-, DSGVO-, NIS2-/NISG-Compliance-Schnittstellen, kein `ppc-sealservice`, keine SBOM/VEX-Auslieferung.
  - Kein Pebble-Labor, kein zweiter Ausfall-Nameserver, kein dynamisches DNSSEC auf der delegierten Validierungszone.
  - Keine mTLS-Agenten-Infrastruktur und keine harte TLS-Self-Enforcement-Sperre.

---

## 2. Architektur (Single Go Binary)

Der gesamte Dienst läuft als **ein einziges statisches Go-Binary** (`cmd/acme-dns-service`, systemd-Unit [deploy/acme-dns-service.service](../deploy/acme-dns-service.service)) mit zwei offiziellen bzw. etablierten Go-Bibliotheken:

- **`github.com/miekg/dns`** für den autoritativen DNS-01 Responder
- **`golang.org/x/crypto/acme`** für das Let’s-Encrypt-ACME-v2-Protokoll

### Komponenten im Prozess

| Paket | Aufgabe |
|---|---|
| `internal/config` | Lädt JSON-Konfiguration (`/etc/acme-dns-service/config.json`), validiert Zone, Ports, Umgebung (`staging` / `production`) und Intervalle. |
| `internal/dns01` | Autoritativer DNS-Server auf **UDP & TCP Port 53** ausschließlich für die delegierte Validierungszone (z. B. `acme.brz.co.at.`). Unterstützt SOA, NS, parallele TXT-Werte (Apex + Wildcard), 0x20-Case-Preservation, NXDOMAIN/NODATA und lehnt fremde Zonen (`REFUSED`) sowie Rekursion ab. |
| `internal/acmeclient` | Verwaltet getrennte Let’s-Encrypt-Kontoschlüssel (`account-staging.key`, `account-production.key`), führt DNS-01-Validierungen mit externer Sichtprüfung (`1.1.1.1:53`) durch, räumt TXT-Einträge per `defer` garantiert wieder auf und prüft per Hintergrund-Scheduler alle 6 Stunden auf fällige Erneuerungen. |
| `internal/store` | Atomare Persistenz in `/var/lib/acme-dns-service/state.json` (Domains, Status, Ablaufdaten, letzte 100 Logzeilen) sowie Zertifikatsdateien unter `certs/<id>/fullchain.pem` (`0644`) und `privkey.pem` (`0600`). |
| `internal/webhook` | Sendet nach jeder Ausstellung/Erneuerung einen HTTP-`POST` (bis zu 3 Versuche mit Backoff) mit optionaler `HMAC-SHA256`-Signatur (`X-Signature-256`) inklusive `fullchain_pem` und `privkey_pem` an die konfigurierte App-Webhook-URL. |
| `internal/web` | Eingebettete interne Webseite (`go:embed`, ohne externe CDNs) sowie JSON-REST-API unter `/api/v1/certs/...` auf `http_listen` (Standard `127.0.0.1:8080`). |

---

## 3. Schlüssel- und Zertifikatsmodell

- **Zentrale Schlüsselerstellung:** Der Dienst erzeugt bei jeder Ausstellung/Erneuerung ein frisches **ECDSA-P-256**-Schlüsselpaar samt CSR direkt selbst.
- **Verteilung an Apps:** Apps erhalten neue Zertifikate wahlweise:
  1. **Push:** direkt im JSON-Body des ausgehenden Webhooks (`fullchain_pem`, `privkey_pem`), oder
  2. **Pull:** über `GET /api/v1/certs/{id}/fullchain.pem` und `GET /api/v1/certs/{id}/privkey.pem` (geschützt per `Authorization: Bearer <api_token>`).
- **Erneuerungsregel:** Automatische Erneuerung, sobald kein Zertifikat vorhanden ist oder die Restlaufzeit `≤ renew_before_days` (Standard: 30 Tage) bzw. `≤ L/3` bei kürzeren Zertifikaten beträgt.

---

## 4. Netz- und Sicherheitsgrenzen

1. **Öffentlich erreichbar:** Ausschließlich **UDP 53 und TCP 53** für die delegierte DNS-01-Zone (`acme.brz.co.at.`).
2. **Nur intern erreichbar:** Webseite und REST-API (`http_listen`, z. B. `127.0.0.1:8080` per SSH-Tunnel, WireGuard/Tailscale oder internem Reverse Proxy).
3. **Zugriffsschutz:**
   - Web-UI: HTTP Basic Auth (`ui_user` / `ui_pass`)
   - REST-API: `Authorization: Bearer <api_token>`
   - Ausgehende Webhooks: `X-Signature-256: sha256=<HMAC-SHA256>` (`webhook_secret`)
4. **Systemd-Härtung:** Eigener unprivilegierter Benutzer `acmedns`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` für Port 53, `ProtectSystem=strict`, `NoNewPrivileges=yes`, Schreibzugriff nur auf `/var/lib/acme-dns-service`.

---

## 5. Inbetriebnahme-Ablauf (Staging → Produktion)

1. **DNS-Delegation (bereits erledigt):** `acme.brz.co.at.` per `NS` auf `acme-dns.brz.co.at.` (`185.44.54.102`), ohne DNSSEC-DS.
2. **Installation:** Binary, `config.json` (zuerst `"acme_env": "staging"`) und `acme-dns-service.service` einrichten (siehe [README.md](../README.md)).
3. **Staging-Test:** Erste Testdomain im Web-UI anlegen, angezeigten `_acme-challenge`-CNAME setzen, **„CNAME prüfen“** → **„Erneuern“** → Webhook testen.
4. **Produktivschaltung:** In `config.json` auf `"acme_env": "production"` umstellen, Dienst neu starten, Zertifikat neu ausstellen. Ab dann übernimmt der 6-Stunden-Scheduler die automatische Erneuerung.
5. **SeDat-Sync (`CERT_ID`):** Bei Pull-Clients wie `sync-sedat-cert.sh` (`/etc/sedat/acme-sync.env`) muss `CERT_ID` immer exakt zur `id` (Slug der Hauptdomain, abrufbar über Dashboard oder `GET /api/v1/certs`) passen – bei Abweichung oder solange der Status nicht `valid` ist, liefert der Download-Endpunkt `HTTP 404`. `deploy/install-debian13.sh` gibt bei jedem Update eine entsprechende Erinnerung aus.
