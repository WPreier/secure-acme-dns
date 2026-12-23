# Konzept: acme-dns-service (Interner Let’s-Encrypt DNS-01 Dienst)

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Sprache / Language:** **Deutsch** · [English](concept.en.md)  
> **Stand:** 23.12.2026 · **Version:** `0.1.1` · **Verantwortlich:** Wolfgang Preier  
> **Status:** Verbindliche aktuelle Architektur- und Betriebsgrundlage. Alle älteren Planungs- und Labor-Dokumente (`0.0.1`–`0.0.9`) sind **abgelöst** und nur noch in der [Git-Historie](https://github.com/WPreier/secure-acme-dns/tree/827d5dd57682a5268c0716fdba7cf5f6d2500ed6/docs/archiv) einsehbar.

---

## 1. Ziel und Betriebsrahmen

`acme-dns-service` stellt vollautomatisch TLS-Zertifikate über **Let’s Encrypt (ACME DNS-01)** für interne Dienste und Apps aus, erneuert sie im Hintergrund und betreibt zusätzlich eine **eingebaute interne Root-CA** für rein interne Zertifikate und mTLS.

- **Einsatzbereich:** Rein interner Eigenbetrieb auf `acme-dns.brz.co.at` (`185.44.54.102` / intern `192.168.36.30`).
- **Bewusste Abgrenzung (Nicht-Ziele):**
  - Kein öffentlicher Dienst für Dritte, kein kommerzielles Produkt.
  - Keine CRA-, DSGVO-, NIS2-/NISG-Compliance-Schnittstellen, kein `ppc-sealservice`, keine SBOM/VEX-Auslieferung.
  - Kein Pebble-Labor, kein zweiter Ausfall-Nameserver, kein dynamisches DNSSEC auf der delegierten Validierungszone.

---

## 2. Architektur (Single Go Binary)

Der gesamte Dienst läuft als **ein einziges statisches Go-Binary** (`cmd/acme-dns-service`, systemd-Unit [deploy/acme-dns-service.service](../deploy/acme-dns-service.service)) mit zwei etablierten Go-Bibliotheken:

- **`github.com/miekg/dns`** für den autoritativen DNS-01 Responder
- **`golang.org/x/crypto/acme`** für das Let’s-Encrypt-ACME-v2-Protokoll

### Komponenten im Prozess

| Paket | Aufgabe |
|---|---|
| `internal/config` | Lädt JSON-Konfiguration (`/etc/acme-dns-service/config.json`) inkl. Zeilen-/Spaltenangabe bei Syntaxfehlern; validiert Zone, Ports, Umgebung (`staging` / `production`), TLS/mTLS, `allowed_cidrs` und Intervalle. |
| `internal/dns01` | Autoritativer DNS-Server auf **UDP & TCP Port 53** ausschließlich für die delegierte Validierungszone (z. B. `acme.brz.co.at.`). Unterstützt SOA, NS, TXT (`TTL 1 s`), 0x20-Case-Preservation, NXDOMAIN/NODATA und lehnt fremde Zonen (`REFUSED`) sowie Rekursion ab. |
| `internal/acmeclient` | Verwaltet getrennte Let’s-Encrypt-Kontoschlüssel (`account-staging.key`, `account-production.key`), prüft alle SAN-CNAMEs (`CheckCNAME`), validiert Multi-SAN-Orders sequentiell mit EDNS0/TCP-Fallback und `2 s` Cache-Pause (10 min Gesamt-Timeout), räumt TXT-Einträge garantiert wieder auf und prüft per Hintergrund-Scheduler alle 6 Stunden auf fällige Erneuerungen. |
| `internal/localca` | Eingebaute 10-Jahres-ECDSA-P-256-Root-CA unter `data_dir/ca/` (`ca.crt`, `ca.key`). Erstellt automatisch das eigene HTTPS-Serverzertifikat (`tls_auto`) sowie interne Server-, mTLS-Client- (`is_client: true`) und selbstsignierte Zertifikate. |
| `internal/store` | Atomare Persistenz in `/var/lib/acme-dns-service/state.json` (Domains, Status, Ablaufdaten, letzte 100 Logzeilen gespiegelt ins systemd-Journal) sowie Zertifikatsdateien unter `certs/<id>/fullchain.pem` (`0644`) und `privkey.pem` (`0600`). |
| `internal/webhook` | Sendet nach jeder Ausstellung/Erneuerung einen HTTP-`POST` (bis zu 3 Versuche mit Backoff) mit optionaler `HMAC-SHA256`-Signatur (`X-Signature-256`) inklusive `fullchain_pem` und `privkey_pem` an die konfigurierte App-Webhook-URL. |
| `internal/web` | Eingebettete, zweisprachige Admin-Webseite (**DE / EN umschaltbar**, `go:embed`, ohne externe CDNs) sowie JSON-REST-API unter `/api/v1/certs/...` und `/api/v1/ca/...` mit nativem TLS 1.3, optionalem mTLS, CIDR-Allowlist und optionalem Proxy-HMAC. |

---

## 3. Schlüssel- und Zertifikatsmodell

- **Zentrale Schlüsselerstellung:** Der Dienst erzeugt bei jeder Ausstellung/Erneuerung ein frisches **ECDSA-P-256**-Schlüsselpaar samt CSR direkt selbst.
- **Verteilung an Apps und Proxies:**
  1. **Push:** direkt im JSON-Body des ausgehenden Webhooks (`fullchain_pem`, `privkey_pem`), oder
  2. **Pull:** über `GET /api/v1/certs/{id}/fullchain.pem` und `GET /api/v1/certs/{id}/privkey.pem` (geschützt per `Authorization: Bearer <api_token>` und optional mTLS).
- **Erneuerungsregel:** Automatische Erneuerung, sobald kein Zertifikat vorhanden ist oder die Restlaufzeit `≤ renew_before_days` (Standard: 30 Tage) bzw. `≤ L/3` bei kürzeren Zertifikaten beträgt.

---

## 4. Netz- und Sicherheitsgrenzen

1. **Öffentlich erreichbar:** Ausschließlich **UDP 53 und TCP 53** für die delegierte DNS-01-Zone (`acme.brz.co.at.`).
2. **Nur intern erreichbar:** Webseite und REST-API (`http_listen`), abgesichert durch TLS 1.3 + mTLS (`tls_require_client_cert: true`), IP-Allowlist (`allowed_cidrs`) und optionalen internen Reverse Proxy (z. B. `sedat@intern` auf `kmbhelp`).
3. **Zugriffsschutz:**
   - Transport: TLS 1.3 + optionales mTLS (Client-Zertifikat aus interner Root-CA)
   - Netz: `allowed_cidrs` + optionales Proxy-HMAC (`X-Proxy-Time` + `X-Proxy-Signature`)
   - Web-UI: HTTP Basic Auth (`ui_user` / `ui_pass`), schreibende Anfragen fremder Webseiten werden abgelehnt (CSRF-Schutz)
   - REST-API: `Authorization: Bearer <api_token>`
   - Ausgehende Webhooks: `X-Signature-256: sha256=<HMAC-SHA256>` (`webhook_secret`)
4. **Systemd-Härtung:** Eigener unprivilegierter Benutzer `acmedns`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` für Port 53, `ProtectSystem=strict`, `NoNewPrivileges=yes`, Schreibzugriff nur auf `/var/lib/acme-dns-service`.

---

## 5. Inbetriebnahme-Ablauf (Staging → Produktion)

1. **DNS-Delegation:** `acme.brz.co.at.` per `NS` auf `acme-dns.brz.co.at.` (`185.44.54.102`), ohne DNSSEC-DS.
2. **Installation:** Binary, `config.json` (zuerst `"acme_env": "staging"`) und `acme-dns-service.service` einrichten (siehe [README.md](../README.md)).
3. **Staging-Test:** Erste Testdomain im Web-UI anlegen, angezeigte `_acme-challenge`-CNAMEs setzen, **„CNAME prüfen“** → **„Erneuern“** → ggf. Webhook testen.
4. **Produktivschaltung:** In `config.json` auf `"acme_env": "production"` umstellen, Dienst neu starten, Zertifikat neu ausstellen. Ab dann übernimmt der 6-Stunden-Scheduler die automatische Erneuerung.
5. **SeDat-Sync (`CERT_ID`):** Bei Pull-Clients wie `sync-sedat-cert.sh` (`/etc/sedat/acme-sync.env`) muss `CERT_ID` immer exakt zur `id` (Slug der Hauptdomain, abrufbar über Dashboard oder `GET /api/v1/certs`) passen – bei Abweichung oder solange noch nie ein Zertifikat ausgestellt wurde, liefert der Download-Endpunkt `HTTP 404`. Ein vorhandenes Zertifikat liefert er unabhängig vom Status. `deploy/install-debian13.sh` gibt bei jedem Update eine entsprechende Erinnerung aus.
