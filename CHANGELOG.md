<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Changelog

> **Sprache / Language:** **Deutsch** · [English](CHANGELOG.en.md)  
> **Autoren / Pflege:** Wolfgang Preier (Entwickler / Projektleitung) & **Antigravity** (AI Co-Author, kein Maintainer)

Alle wesentlichen Änderungen an **secure-acme-dns** werden nach [SemVer 2.0.0](https://semver.org/lang/de/) dokumentiert.

## Laborsoftware 0.0.2 – unveröffentlicht

- [Debian-13-Anleitung](docs/07-installation-debian-13.md) für Aufbau,
  netzisolierte Tests, manuell gestartete systemd-Versuche mit nginx,
  Apache und SeDat sowie Rückbau.
- Softwarekennung in `LAB_VERSION`, CRA-Schema, CycloneDX und OpenVEX
  abgeglichen. Die Tests prüfen auch die Dokument-ID des VEX und weisen
  eine abweichende Produktversion zurück.
- Unveränderter Laborablauf und unveränderte Abhängigkeiten. Am
  [geprüften Labor-Commit](https://github.com/WPreier/secure-acme-dns/commit/8a3c136a2766d86843b0ddf3d32814c99986f149)
  war der Dokumentationsstand `0.0.7`; der Tag `v0.0.2` gehört zur Planung.

## Laborsoftware 0.0.1 – unveröffentlicht

- Erste lauffähige, rein lokale DNS-01-Ausstellung und manuell ausgelöste
  Erneuerung mit Pebble, eigenem DNS-Responder und festem Testprofil.
- Unix-Socket mit UID-Prüfung, strikter JSON-Vertrag, getrennte Prozesse für
  Agent und Aussteller, mTLS und dauerhaft bestätigte Aufträge pro Versuch.
- Geprüfte TLS-Aktivierung für nginx, Apache und SeDat mit Rückfall auf die
  vorherige gültige Generation. Tests mit echten Verbrauchern und simulierten
  Ausfällen, lokale Lizenz-, SBOM- und VEX-Auskunft.
- [Laboranleitung inklusive Grenzen](docs/06-labor-0.0.1.md). Kein Release,
  keine öffentliche CA und keine Änderungen an installierten Diensten.

Die [Laborsoftware](LAB_VERSION) hat eine eigene Versionsnummer. Die folgenden
Einträge betreffen die bisherige [Planung und Dokumentation](VERSION).

## [0.1.1] - 2026-12-23

### Sicherheit
- **Öffentliche Platzhalter gesperrt:** Der Dienst startet nicht mehr, wenn `api_token` oder `ui_pass` noch den Platzhalter aus `config.example.json` enthält. Leere Zugangsdaten bleiben erlaubt, werden beim Start aber als Warnung protokolliert.
- **Installationsskript:** Erzeugt bei einer Neuinstallation zufällige Werte für `api_token` und `ui_pass`. Bei einem Update mit Platzhaltern bricht es ab, bevor der laufende Dienst gestoppt wird.
- **CSRF-Schutz:** Schreibende Anfragen fremder Webseiten an Web-UI und REST-API werden mit `403` abgelehnt. API-Clients ohne Browser sind nicht betroffen.

### Behoben
- **Root-CA:** Fehlt nur `ca.crt` oder nur `ca.key`, meldet der Dienst einen Fehler, statt die verbliebene Datei mit einer neuen CA zu überschreiben.
- **Version:** Das Binary liest seine Version aus `VERSION` und meldet nicht mehr `0.0.14`.
- **CI:** Data Race im Test `TestCheckCNAMEVerifiesAllSANs` behoben. `make test-race` führt dieselbe Prüfung wie die CI lokal aus.
- **Serverzertifikat:** Geänderte `tls_sans`, `ns_host` oder `ns_ip` gelten ab dem nächsten Neustart. Bisher blieb das alte Zertifikat in Gebrauch, bis es weniger als 30 Tage gültig war.
- **Hängender Status:** Ein nach einem Absturz verbliebener Status `renewing` wird beim Start auf `valid` oder `pending` zurückgesetzt und protokolliert.
- **Englische Oberfläche:** Ereignisse, Webhook-Status und Fehlermeldungen erscheinen in der gewählten Sprache. Die API liefert zusätzlich `last_error_en`, `last_webhook_status_en` und `message_en`. Ältere Einträge und das systemd-Journal bleiben deutsch.
- **Doku zum PEM-Download:** `404` kommt nur, solange noch nie ein Zertifikat ausgestellt wurde, nicht bei jedem Status außer `valid`.

### Entfernt
- Abgelöste Planungs- und Labor-Dokumente unter `docs/archiv/`. Sie bleiben in der Git-Historie erhalten.

## [0.1.0] - 2026-12-21

### Meilenstein (Minor Release)
- **Zweisprachige Admin-Webseite (Deutsch / Englisch umschaltbar):** Neuer Sprachumschalter (`DE | EN`) in der Kopfzeile mit Cookie-Persistenz (`lang`) und `Accept-Language`-Fallback; sämtliche Oberflächen- und Statusmeldungen vollständig zweisprachig (`internal/web/i18n.go`).
- **Vollständige englische Dokumentation (beide Sprachen gepflegt):** Englische Fassungen für alle aktiven Unterlagen ergänzt ([README.en.md](README.en.md), [docs/concept.en.md](docs/concept.en.md), [SECURITY.en.md](SECURITY.en.md), [CHANGELOG.en.md](CHANGELOG.en.md)) und mit den deutschen Originalen ([README.md](README.md), [docs/konzept.md](docs/konzept.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)) vollständig abgeglichen.
- **Gesamtprüfung aller Unterlagen:** Versionsstände, Komponentenübersicht (`internal/localca`, TLS 1.3/mTLS, Multi-SAN-CNAME-Prüfung, 1-Sekunden-TXT-TTL), `brz.co.at`-Konfiguration und SeDat-Sync-Dokumentation durchgehend aktualisiert und verifiziert.

## [0.0.19] - 2026-12-20

### Dokumentiert & Verbessert
- **Doku (`README.md`, `docs/konzept.md`):** Abschnitt zur SeDat-Anbindung (`sync-sedat-cert.sh`) und dem `CERT_ID`-Abgleich (`GET /api/v1/certs`, `HTTP 404`-Ursachen) ergänzt.
- **Update-Erinnerung (`deploy/install-debian13.sh`):** Gibt jetzt bei jedem Update automatisch eine Erinnerung zum Abgleich von `CERT_ID` in `/etc/sedat/acme-sync.env` aus (und Kommentar von `wmd.at` auf `brz.co.at` aktualisiert).

## [0.0.18] - 2026-12-20

### Behoben
- **DNS-01 Secondary-Validation-Cache bei Multi-SAN auf demselben CNAME-Label:** TXT-TTL und SOA-Minimum-TTL von `10 s` auf `1 s` gesenkt und `2 s` Pause zwischen aufeinanderfolgenden Domains ergänzt, damit Let's Encrypt Secondary-Validatoren nicht mehr den 4 Sekunden alten TXT-Wert der vorherigen Domain aus dem Cache lesen.

## [0.0.17] - 2026-12-20

### Behoben & Verbessert
- **Große Multi-SAN-Zertifikate (10+ Domains auf demselben CNAME-Label):**
  - DNS-01-Challenges werden jetzt pro Autorisierung einzeln veröffentlicht, validiert und direkt wieder entfernt, sodass das gemeinsame CNAME-Label nie durch >512 Byte große UDP-TXT-Antworten überläuft.
  - `waitForDNS` nutzt jetzt EDNS0 (4096 Byte) + automatischen TCP-Fallback und wartet pro Domain maximal 10 s statt 45 s.
  - Gesamt-Timeout für Ausstellung/Erneuerung von 3 auf 10 Minuten erhöht.

## [0.0.16] - 2026-12-20

### Behoben
- **`CheckCNAME` prüft jetzt alle SANs:** Bisher prüfte „CNAME prüfen“ nur die Hauptdomain (`rec.Domain`) und meldete fälschlicherweise *OK*, wenn ein zusätzlicher SAN-CNAME fehlte oder auf das falsche Ziel zeigte. Jetzt werden alle `_acme-challenge.*`-Einträge (Hauptdomain + sämtliche SANs) geprüft und Abweichungen je Eintrag gemeldet.

## [0.0.15] - 2026-12-19

### Geändert
- Standard-Validierungszone, Nameserver-Hostname, SOA-Adresse, Beispielkonfiguration, Tests und Dokumentation von `wmd.at` auf `brz.co.at` (`acme.brz.co.at.` / `acme-dns.brz.co.at.`) umgestellt.

## [0.0.14] - 2026-12-19

### Verbessert
- **Ausführlicheres Logging im systemd-Journal:**
  - JSON-Syntaxfehler in `config.json` melden jetzt exakt **Zeile und Spalte**.
  - HTTP/HTTPS-Zugriffs- und Ablehnungslogs inkl. Quell-IP, Statuscode, Dauer, mTLS-Client-CN und Grund (`ip_not_in_allowed_cidrs`, `invalid_proxy_hmac`).
  - DNS-01-Logs bei TXT-Publish/Remove und beantworteten TXT-Challenge-Abfragen.
  - Alle internen Ereignisse (`store.Log`) werden direkt ins Journal gespiegelt.

## [0.0.13] - 2026-12-19

### Hinzugefügt
- **Eingebaute interne Root-CA & selbstsignierte Zertifikate (`internal/localca`):** Erzeugt automatisch eine persistente 10-Jahres-Root-CA (`ca.crt` / `ca.key`) unter `data_dir/ca/` für interne Dienste, SeDat-mTLS und das Tesla-Fahrtenbuch.
- **CA- & Self-Signed-Schnittstellen (API & Web-UI):** `GET /api/v1/ca/root.crt`, `POST /api/v1/ca/issue` (Server- oder mTLS-Client-Zertifikate mit DNS-/IP-SANs), `POST /api/v1/ca/selfsigned` sowie neuer Bereich *„Interne CA & Selbstsignierte Zertifikate“* in der Webseite.
- **Natives HTTPS (TLS 1.3), mTLS, IP-Allowlist & Proxy-HMAC:** `tls_enabled`, `tls_auto` (automatisches Serverzertifikat aus interner CA), `tls_require_client_cert` (mTLS kompatibel mit SeDat `upstream_mtls_*`), `allowed_cidrs` und optionales `proxy_hmac_secret` (`X-Proxy-Time` + `X-Proxy-Signature`).

## [0.0.12] - 2026-12-19

### Hinzugefügt
- `-version`-Flag im Binary (`acme-dns-service -version`).
- `PUT /api/v1/certs/{id}` zum nachträglichen Ändern von `webhook_url` und `webhook_secret` ohne Löschen des Zertifikats.
- Automatisches 5-Sekunden-Refresh im Web-UI während laufender Erneuerungen sowie vollständige Multi-SAN-CNAME-Anzeige.
- Ein-Befehl-Installationsskript [deploy/install-debian13.sh](deploy/install-debian13.sh) für Debian 13.
- Unit-Tests für `internal/config` und `internal/acmeclient` (alle internen Pakete abgedeckt).

## [0.0.11] - 2026-12-19

### Hinzugefügt
- Neues verbindliches Architektur- und Betriebskonzept [docs/konzept.md](docs/konzept.md) für den schlanken, rein internen `acme-dns-service` (Let’s Encrypt DNS-01, zentrale Schlüsselerstellung, Auto-Renew, Web-UI & Webhooks).
- Archiv-Hinweis [docs/archiv/README.md](https://github.com/WPreier/secure-acme-dns/blob/827d5dd57682a5268c0716fdba7cf5f6d2500ed6/docs/archiv/README.md).

### Geändert
- Alle veralteten Planungs- und Labor-Dokumente (`0.0.1`–`0.0.9`) nach `docs/archiv/` verschoben.
- [SECURITY.md](SECURITY.md), [NOTICE](NOTICE) und [README.md](README.md) auf den aktuellen Stand `0.0.11` bereinigt (Pebble-/CRA-Altlasten entfernt).

## [0.0.10] - 2026-12-19

### Hinzugefügt
- Schlanker, eigenständiger **ACME DNS-01 Service** (`cmd/acme-dns-service`) als einzelnes Go-Binary für den internen Betrieb mit **Let’s Encrypt** (Staging & Produktion).
- Autoritativer DNS-01 Responder (`internal/dns01`, `github.com/miekg/dns`) für UDP & TCP Port 53 (SOA, NS, dynamische parallele TXT-Werte, 0x20-Case-Preservation, NXDOMAIN/NODATA, keine Rekursion).
- Automatische Zertifikats- und Schlüsselerstellung (ECDSA P-256) sowie Hintergrund-Erneuerung über das offizielle Go-Paket `golang.org/x/crypto/acme` (`internal/acmeclient`), mit atomarem JSON-/PEM-Speicher (`internal/store`).
- Interne Webseite (`internal/web`, `go:embed`, optional Basic Auth) mit Domain-Verwaltung, CNAME-Prüfung, Ein-Klick-Erneuerung, PEM-Download und Live-Protokoll.
- Eingehende REST-API (`/api/v1/certs/...`, Bearer-Token) und ausgehende signierte App-Webhooks (`internal/webhook`, `X-Signature-256` HMAC-SHA256 inkl. `fullchain_pem` & `privkey_pem`).
- Deployment-Vorlagen (`config.example.json`, `deploy/acme-dns-service.service`), CI-Workflow (`.github/workflows/ci.yml`) und aktualisiertes `README.md` / `Makefile`.

### Entfernt
- Komplettes Pebble-Labor (`cmd/secure-acme-lab`, `cmd/secure-acme-cli`, alte `internal/*`-Pakete, `tests/`, `schemas/`, `sbom/`, `assets.go`, `LAB_VERSION`, `.github/workflows/labor.yml`, `docs/06-labor-0.0.1.md`, `docs/07-installation-debian-13.md`).

## [0.0.9](https://github.com/WPreier/secure-acme-dns/commit/a7a0e9dab19053d2a8c43e07db641f73e2a6d5a3) - 2026-12-19

### Geändert
- Produktivkonzept nach der Gegenlese
  präzisiert: Guard mit Live-SNI-Vergleich, externer Überwachung und Graceful
  Drain; unsignierte Validierungszone ohne DS, signierte Snapshots per mTLS
  an NS1 und NS2 und Abbruch bei abweichenden Zonenständen.
- Profil bei unbekanntem Order-Ergebnis sperren, Entsperrung quittieren.
  Rechteentzug und gezielte TXT-Bereinigung getrennt behandeln. Offene
  Bereinigung blockiert die Aktivierung nicht. Erneuerung auf Sekunden
  abrunden, feste Ablaufstufen nur für `classic` ab 30 Tagen Laufzeit.
- Prüfbriefing enthält die sofortige
  NISG-Vorabaufgabe, Meilensteine, Abweichungen von v3 und die Trennung
  zwischen Betriebslogs und geschütztem Zuordnungsregister.
- Nur [Dokumentation](VERSION) von `0.0.8` auf `0.0.9` erhöht.
  [Laborsoftware](LAB_VERSION) unverändert `0.0.2`. Kein neuer Tag,
  keine Installations-, Staging- oder Produktivfreigabe.

## [0.0.8](https://github.com/WPreier/secure-acme-dns/commit/7b2588a1f396a909d3fc15113e164bd131d7ecc5) - 2026-12-18

### Hinzugefügt
- Produktivkonzept für `acme-dns.wmd.at`:
  Zielarchitektur für DNS-01 mit Let’s Encrypt, lokale Schlüssel, Erneuerung,
  Ablaufüberwachung, Rückfall, rechtliche Prüfpunkte und offene Entscheidungen.
- Eigenständiges Prüfbriefing mit
  Abgrenzung des Pebble-Labors, Risiken, Fragen und commitgebundenen Quellen.

### Geändert
- Nur [Dokumentationsversion](VERSION) von `0.0.7` auf `0.0.8` erhöht,
  Wegweiser und Versionshinweise angepasst. Die [Laborversion](LAB_VERSION)
  bleibt `0.0.2`. Kein Software-Release, keine Staging- oder Produktivfreigabe.

## [0.0.7] - 2026-12-16

### Hinzugefügt
- **Zwei weitere Zielverbraucher-Profile für `v0.1.0 – Labor`:** Neben `nginx` werden nun bereits im ersten Labor-Meilenstein ein **`apache`-Profil (`apache2`)** (`apache2ctl configtest` + `systemctl reload apache2`) und ein **`sedat`-Profil** ([WPreier/sedat](https://github.com/WPreier/sedat)) vollständig abgenommen.
- **Landlock-Inode-Erhalt für `sedat`:** Nach Prüfung des `sedat`-Repositories und der `sedat-zertifikat`-Anleitung wurde das inode-erhaltende Schreiben in `/etc/sedat/tls/{fullchain,privkey}.pem` (`root:sedat`, `0640`, kein `rename`-Inode-Wechsel) inkl. `sedat --validate`, Reload via Admin-Unix-Socket/`SIGHUP` und `ready`-/SNI-Prüfung verbindlich spezifiziert.

### Geändert
- [docs/05-implementierungsplan-v3.md](docs/05-implementierungsplan-v3.md), [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md), [docs/03-aktivitaetsprotokoll.md](docs/03-aktivitaetsprotokoll.md), [README.md](README.md) und [VERSION](VERSION) (`0.0.7`) aktualisiert.

## [0.0.6] - 2026-12-16

### Hinzugefügt
- **Schnittstelle zu `ppc-sealservice` (`https://seals.ppc.at/`, API v1 / `ppc-nachweis/1`):** Nach Prüfung von [WPreier/ppc-sealservice](https://github.com/WPreier/ppc-sealservice) (Stand `0.2.0`) wurde ein entkoppelter Pure-Go-Client `internal/sealclient` (`SealServicePort`, 0 neue Abhängigkeiten) für die kryptografische Versiegelung aller CRA-Dokumente eingeplant (`POST /v1/hashes`, `GET /v1/nachweis/{hash}`, `GET /schluessel/`, HMAC-4-Header-Auth, `seals/*.ppc-nachweis.json`, `schemas/ppc-nachweis.schema.json`, CLI `seal-submit` & offline `verify-seal`, Endpunkt `GET /v1/cra-seals`).
- **Zirkelabhängigkeits-Schutz:** Explizite Architekturentscheidung, dass `ppc-sealservice`-Versiegelungen strikt entkoppelt (Build/Release/CLI) laufen und niemals im kritischen Pfad der ACME-DNS-01-Zertifikatserneuerung liegen (da `seals.ppc.at` selbst Zertifikate über `secure-acme-dns` beziehen kann).

### Geändert
- [docs/05-implementierungsplan-v3.md](docs/05-implementierungsplan-v3.md), [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md), [docs/03-aktivitaetsprotokoll.md](docs/03-aktivitaetsprotokoll.md), [README.md](README.md) und [VERSION](VERSION) (`0.0.6`) entsprechend aktualisiert.

## [0.0.5] - 2026-12-15

### Hinzugefügt
- **Strikte JSON-Vertragsabsicherung:** Formale JSON-Schemas (`schemas/`, Draft 2020-12) und Zero-Tolerance-Parser `internal/jsonstrict` (Größen-/Tiefenlimits, `DisallowUnknownFields`, Duplicate-Key-Ablehnung, EOF-Check, exakte Feldformate, Fuzzing) in [docs/05-implementierungsplan-v3.md](docs/05-implementierungsplan-v3.md) und [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md) (Abschnitt 3.1a).
- **Vollständige CRA-Schnittstellen, -Dokumente & -Siegel (EU 2024/2847):** Erweitert um `GET /v1/cra-sbom`, `GET /v1/cra-vex`, `secure-acme-cli verify-seal`, CRA-Anhang-VII-Dokumentation (`docs/cra-technische-dokumentation.md`), CRA-Anhang-V-EU-Konformitätserklärung (`docs/cra-konformitaetserklaerung.md`), SLSA-Build-Provenance, kryptografische Release-Signaturen (`release-manifest.sig`) und `conformity_seal`/CE-Vorbereitung.

### Geändert
- **Klare Scope-Schärfung auf Let’s Encrypt:** Ausschließlich **Let’s Encrypt** mit dem aktuell produktiven **ACME-DNS-01**-Protokoll (Staging/Produktion + Pebble im Labor/CI); Multi-CA, EAB und spekulative Zukunfts-Piloten (`ML-DSA`/MTC) aus der aktuellen Roadmap entfernt (werden erst bei Bedarf in der Zukunft eingebaut).
- [docs/05-implementierungsplan-v3.md](docs/05-implementierungsplan-v3.md), [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md), [docs/01-review-bericht-planbewertung.md](docs/01-review-bericht-planbewertung.md), [docs/03-aktivitaetsprotokoll.md](docs/03-aktivitaetsprotokoll.md), [README.md](README.md) und [VERSION](VERSION) (`0.0.5`) konsistent aktualisiert.

## [0.0.4] - 2026-12-14

- [Zweitprüfung](docs/04-zweitpruefung-plan.md) der beiden Planstände mit Befunden zu DNS, Webhook, Wiederanlauf, Ablaufsperre, kryptografischer Agilität und CRA.
- [Implementierungsplan v3](docs/05-implementierungsplan-v3.md) mit einem Ende-zu-Ende-Laborziel, Freigabenachweisen und einer CRA-Nachweismatrix ergänzt.
- README, Versionsdatei und Aktivitätsprotokoll aktualisiert.

## [0.0.3] - 2026-12-13

### Hinzugefügt
- **Eingebaute CRA-Selbstauskunft (EU 2024/2847) im Plan:** Neuer Abschnitt 3.5 in [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md) für `internal/crainfo` (`go:embed` CycloneDX-1.6-SBOM nach BSI TR-03183-2, OpenVEX 0.2, `NOTICE`/Lizenzen, Support-Zeitraum, Offline-Update-Verifikation `verify-update` ohne Phone-Home, CLI `cra-info`/`sbom`/`licenses`/`vex`, Endpunkt `GET /v1/cra-status` mit JSON-Schema, `SECURITY.md`, CRA-Anhang-II-Hinweise & Hinweis auf Anhang III Klasse I Nr. 9).
- **Befund #11 (P0 · CRA-Lücke)** in [docs/01-review-bericht-planbewertung.md](docs/01-review-bericht-planbewertung.md).

### Geändert
- **5 Startentscheidungen verbindlich verankert** in [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md) (Abschnitt 0) und [docs/01-review-bericht-planbewertung.md](docs/01-review-bericht-planbewertung.md) (Abschnitt 5): Go ≥ 1.25 Zero-CGO (1 Abhängigkeit `golang.org/x/sys`), DNS Modus A in `v0.1.0` + Modus B in `v0.2.0`, Host-Schlüsselwechsel-Regel, `nginx` + `secure-acme-guard` auf Debian 13 / Ubuntu 24.04 LTS, Labor-Startrolle mit CRA-by-Design ab Phase 1.
- **Phase 1 (`v0.1.0`) vorgezogen:** CRA-Selbstauskunft, `SECURITY.md`, SBOM/VEX und Basis-CI starten bereits ab Phase 1 statt erst in Phase 3/4.
- [VERSION](VERSION) auf `0.0.3` erhöht; [README.md](README.md) und [docs/03-aktivitaetsprotokoll.md](docs/03-aktivitaetsprotokoll.md) aktualisiert.

## [0.0.2] - 2026-12-13

### Hinzugefügt
- **Unabhängiger Plan-Review-Bericht:** [docs/01-review-bericht-planbewertung.md](docs/01-review-bericht-planbewertung.md) — systematische Bewertung des Ausgangsplans inkl. 10 konkreter Befunde (Widersprüche, Lücken, Ungenauigkeiten), Bewertung der 4 Reviewpaket-Vorschläge und 5 konkreter Startentscheidungen.
- **Konsolidierter Implementierungsplan v2:** [docs/02-implementierungsplan-v2.md](docs/02-implementierungsplan-v2.md) — hexagonale Port-/Adapter-Architektur (Modus A eingebauter minimaler autoritativer ACME-DNS-Responder + Modus B RFC 2136/TSIG), Zero-CGO-Strategie (1 externe Abhängigkeit `golang.org/x/sys`), konkrete JSON-Verträge, PQC-/Multi-CA-/EAB-Vorbereitung (`X25519MLKEM768` ab Tag 1, `ML-DSA`/MTC-ready), laufzeitadaptives Eskalationsmodell und 4-Phasen-Umsetzungsplan (`v0.1.0` → `v1.0.0`).
- **Aktivitäts- & Entscheidungsprotokoll:** [docs/03-aktivitaetsprotokoll.md](docs/03-aktivitaetsprotokoll.md).
- **Zentrale Versionsdatei:** [VERSION](VERSION) (`0.0.2`, Patch-Erhöhung +1 gegenüber `0.0.1`) und dieses [CHANGELOG.md](CHANGELOG.md).

### Geändert
- [README.md](README.md) um eine vollständige, strukturierte Dokumentations-Navigation erweitert.

## [0.0.1] - 2026-12-13

### Hinzugefügt
- Ausgangsplan [docs/secure-acme-dns.plan.md](docs/secure-acme-dns.plan.md), [docs/ki-reviewpaket.md](docs/ki-reviewpaket.md) und [LICENSE](LICENSE) (`Apache-2.0`).
