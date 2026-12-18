<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Implementierungsplan v2 – `secure-acme-dns`

> **Fachstand:** `0.0.7` vom 16.12.2026, Wien (MEZ) · **[Dokumentation](../VERSION):** `0.0.9` · **Lizenz:** [Apache License 2.0](../LICENSE)
>
> Detail-Referenz zum [Implementierungsplan v3](05-implementierungsplan-v3.md): Let’s Encrypt DNS-01, CRA-Schnittstellen/-Dokumente/-Siegel inkl. `ppc-sealservice`, strikte JSON-Verträge & Verbraucherprofile `nginx`/`apache`/`sedat`. Für den ersten Piloten gilt das [Produktivkonzept](produktiv-acme-dns.plan.md); die Kurzzeitklasse aus § 3.4 gehört nicht dazu.
>
> **Autoren:** Wolfgang Preier (Entwickler / Projektleitung) & **Antigravity** (AI Co-Author – Architektur, CRA-Konzept & Dokumentation, kein Maintainer)  
> **Grundlage:** Konsolidiert [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md) mit den Korrekturen aus dem [Review-Bericht](01-review-bericht-planbewertung.md) sowie den verbindlichen Projektvorgaben vom 13.12.2026 und 15.12.2026.  
> **Leitprinzipien:** (1) `acme-dns`-Protokoll-DNS-Server funktioniert zuverlässig · (2) Gesicherter Update-Webhook mit exaktem, gehärtetem JSON-Vertrag · (3) Ausschließlich **Let’s Encrypt** mit dem aktuell produktiven **ACME DNS-01**-Protokoll (künftige CA-/Protokolländerungen erst bei Bedarf in der Zukunft) · (4) Vollständige Umsetzung aller geforderten **CRA-Schnittstellen, -Dokumente und -Siegel (EU 2024/2847)** · (5) Minimale Bibliotheksabhängigkeiten (0 CGO) & ausführliche, menschenlesbare Dokumentation.

---

## 0. Verbindliche Start- & Scope-Entscheidungen (beschlossen 13.–15.12.2026)

Die folgenden **7 verbindlichen Entscheidungen** grenzen den Umfang klar ab und bilden die feste Basis für die Implementierung ab `v0.1.0`:

| # | Bereich | Verbindlicher Beschluss |
| :-: | :--- | :--- |
| **1** | **Programmiersprache & Dependencies** | **Go ≥ 1.25**, `CGO_ENABLED=0`, statische reproduzierbare Binaries, genau **1 externe Abhängigkeit** (`golang.org/x/sys`, BSD-3-Clause, 0 transitive Abhängigkeiten). |
| **2** | **DNS-Server (`acme-dns`-Protokoll)** | **Modus A** (eingebauter minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53 für die delegierte Validierungszone) in `v0.1.0`; optional **Modus B** (RFC 2136 + TSIG ≥ 256 Bit) in `v0.2.0` hinter demselben `DnsBackendPort`. |
| **3** | **CA-Fokus: Nur Let’s Encrypt** | **Ausschließlich Let’s Encrypt** (`acme-staging-v02.api.letsencrypt.org` & `acme-v02.api.letsencrypt.org`, im lokalen Labor/CI das offizielle LE-Testsystem **Pebble**) mit dem **aktuell genutzten Let’s-Encrypt-ACME-DNS-01-Protokoll** (RFC 8555 + ARI RFC 9773). **Keine anderen CAs**, kein EAB. |
| **4** | **Keine spekulative Zukunftsimplementierung** | Saubere Go-Interfaces (`Ports`) halten die Architektur erweiterbar, aber **zukünftige Protokoll- oder CA-Änderungen** (z. B. künftige PQC-Zertifikate/`ML-DSA`, MTC) werden **erst in der Zukunft eingebaut**, wenn Let’s Encrypt sie produktiv einsetzt. Im internen mTLS-Kanal wird das heute bereits nativ in Go enthaltene TLS 1.3 + `X25519MLKEM768` genutzt. |
| **5** | **JSON-Vertragssicherheit** | **Jede** JSON-Schnittstelle (Webhook, Status, Konfiguration, CRA-Auskunft, Release-Manifest) wird über formale **JSON-Schemas (Draft 2020-12)** und einen strikten Zero-Tolerance-Parser (`internal/jsonstrict`) abgesichert (Größenlimit, `DisallowUnknownFields`, Duplicate-Key-Ablehnung, Single-Value/EOF-Prüfung, Tiefenlimit, exakte Feldformate). |
| **6** | **Host-Root, Verbraucher & Sperre** | Regulärer Endschlüssel-Wechsel am Host im Erneuerungsfenster erlaubt (`require_key_approval: true` optional für sensible Profile). Ziel-Verbraucher ab `v0.1.0 – Labor`: **`nginx`**, **`apache` (`apache2`)** und **[`sedat`](https://github.com/WPreier/sedat)** (inkl. inode-erhaltendem Zertifikats-Update für SeDats Landlock-Sandbox & Reload via Admin-Socket/`SIGHUP`) auf Debian 13 / Ubuntu 24.04 LTS, abgesichert durch den unabhängigen `secure-acme-guard`-Timer ab `T`. |
| **7** | **Vollständige CRA-Umsetzung (EU 2024/2847) & `ppc-sealservice`** | **Alle** geforderten **CRA-Schnittstellen** (CLI + API), **CRA-Dokumente** (`SECURITY.md`, `NOTICE`, SBOM, OpenVEX, Anhang II, Anhang VII, Anhang V EU-Konformitätserklärung) und **CRA-Siegel** über den unabhängigen Dienst **[ppc-sealservice](https://github.com/WPreier/ppc-sealservice)** (`https://seals.ppc.at/`, API v1 / `ppc-nachweis/1`, strikt entkoppelt von ACME-Erneuerungen) werden vollständig umgesetzt — Grundgerüst ab Phase 1 (`v0.1.0`). |

---

## 1. Zielarchitektur (Hexagonal: Ports & Adapters)

Alle sicherheitskritischen Systemgrenzen liegen hinter klar definierten Interfaces (**Ports**). Dadurch lassen sich DNS-Betriebsart, CA-Anbieter, Kryptografie-Algorithmen, Zustandsspeicher und TLS-Verbraucher austauschen, ohne die Kernlogik anzufassen.

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ Ziel-Host (Debian / Ubuntu)                                              │
│                                                                          │
│  [systemd Timer / Dienst]                                                │
│         │  Unix-Socket (/run/secure-acme-dns/webhook.sock, 0660)         │
│         │  Prüfung: SO_PEERCRED (UID/GID) + optionales HMAC-Token        │
│         ▼                                                                │
│  [acme-agent]  ── erzeugt privaten Endschlüssel & CSR LOKAL am Host      │
│         │  (privater Schlüssel verlässt den Host NIEMALS!)               │
│         │                                                                │
│  [secure-acme-guard] (unabhängige systemd-Unit: prüft Live-TLS ab T)     │
└─────────┼────────────────────────────────────────────────────────────────┘
          │  Netzwerk: mTLS 1.3 + X25519MLKEM768 (PQC-Hybrid ab Tag 1)
          │  Client-Cert + Profil-Positivliste + Anti-Replay (±90 s)
          ▼
┌──────────────────────────────────────────────────────────────────────────┐
│ Aussteller-Server (secure-acme-issuer, getrennt administriert)           │
│                                                                          │
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌──────────────────┐  │
│  │ PolicyEngine        │  │ OrderStateMachine   │  │ RenewalScheduler │  │
│  │ (Positivliste, SAN, │  │ (Idempotenz, Locks, │  │ (ARI RFC 9773 +  │  │
│  │  policy_epoch)      │  │  atomarer WAL-Store)│  │  adaptives T-x)  │  │
│  └──────────┬──────────┘  └──────────┬──────────┘  └────────┬─────────┘  │
│             └────────────────────────┼──────────────────────┘            │
│                                      ▼                                   │
│           ┌──────────────────────────────────────────────────┐           │
│           │ Ports (sauber gekapselt, später erweiterbar)     │           │
│           │  • LetsEncryptPort (ACME RFC 8555 DNS-01 + ARI)  │           │
│           │  • DnsBackendPort  (Modus A / optional Modus B)  │           │
│           │  • StateStorePort  (Atomarer Pure-Go WAL-Store)  │           │
│           │  • SignerPort      (ECDSA-P384 / RSA-3072)       │           │
│           └──────────────┬────────────────────┬──────────────┘           │
└──────────────────────────┼────────────────────┼──────────────────────────┘
                           │                    │
         HTTPS (nur ausgehend)         UDP/TCP 53 (Modus A) oder
         Ausschließlich Let's Encrypt  RFC 2136 + TSIG (Modus B)
         (Staging / Prod / Pebble)              │
                           ▼                    ▼
                  [Let's Encrypt CA]  [Delegierte Validierungszone]
                  liest TXT aus       z. B. auth.example.net
                  öffentlichem DNS    (_acme-challenge.app.example.org
                                       ──CNAME──▶ p7.auth.example.net)
```

### Warum zwei DNS-Modi (`DnsBackendPort`)?
- **Modus A – Eingebauter minimaler autoritativer ACME-DNS-Responder (Standard für Standalone):**
  - Lauscht gezielt auf UDP/TCP 53 **ausschließlich** für die delegierte Validierungszone (z. B. `auth.example.net`).
  - Beantwortet **nur** `SOA`, `NS` und aktiv freigegebene `TXT`-Einträge (Standardantwort sonst `NXDOMAIN` / `NOERROR` leer; keine Rekursion, `RA=0`, `AA=1`).
  - Eingebautes Response Rate Limiting (RRL), Paketgrößenbegrenzung, sauberes TCP-Fallback, keine Berührung der Hauptdomain.
  - Vorteil: Funktioniert mit **jedem** DNS-Provider (einfach einmalig `NS`-Delegation oder `CNAME` setzen — null API-Tokens für die Hauptzone nötig!).
- **Modus B – RFC 2136 + TSIG Adapter (für vorhandene BIND-/Knot-Infrastruktur):**
  - Sendet signierte DNS-Updates (`HMAC-SHA-256` / `HMAC-SHA-384`, Schlüssel ≥ 256 Bit) mit strikter RRset-Vorbedingung (kein Überschreiben fremder TXT-Werte).

---

## 2. Minimal-Abhängigkeiten-Strategie (Zero-CGO, Auditierbar)

| Bereich | Geplante Umsetzung | Externe Abhängigkeiten | Begründung |
| :--- | :--- | :---: | :--- |
| **Sprache & Build** | **Go ≥ 1.25**, `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` | **0** | Statische, deterministische Linux-Binaries ohne C-Bibliotheken. |
| **HTTP, TLS 1.3, mTLS, PQC-KEX** | Go `net/http`, `crypto/tls` (`X25519MLKEM768` nativ) | **0** | Volle Kontrolle über Cipher-Suites, Timeouts, Größenlimits. |
| **X.509, CSR, ECDSA/RSA** | Go `crypto/x509`, `crypto/ecdsa`, `crypto/rsa` | **0** | Keine eigene Kryptografie; heute von Let’s Encrypt produktiv unterstützt. |
| **ACME v2 (Let’s Encrypt DNS-01 + ARI)** | Eigenes kompaktes Paket `internal/acme` (~550 LOC auf Go-Stdlib) | **0** | Exakt auf Let’s Encrypt RFC 8555 (DNS-01) + RFC 9773 (ARI) zugeschnitten, kein unnötiger Multi-CA-/EAB-Ballast. |
| **Strikte JSON-Vertragsprüfung** | Eigenes `internal/jsonstrict` + formale Schemas in `schemas/` | **0** | Zero-Tolerance-JSON-Parser (Duplicate-Key-Ablehnung, Tiefen-/Größenlimits, `DisallowUnknownFields`, EOF-Check). |
| **Zustandsspeicher** | Eigenes `internal/store` (atomarer JSON-Snapshot + WAL + `fsync`) | **0** | Kein `mattn/go-sqlite3`, kein CGO, < 1 MB bei 1.000 Profilen, crash-sicher. |
| **DNS-Wireformat & Responder** | Eigenes `internal/dnswire` (RFC 1035/6891/8945: `SOA`, `NS`, `TXT`, `EDNS0`, `TSIG`) | **0** | Extrem kleine Angriffsfläche (~500 LOC, voll fuzzed mit `go test -fuzz`). |
| **Linux-Syscalls (`SO_PEERCRED`, `flock`)** | `golang.org/x/sys/unix` *(einzige gepinnte Offiziell-Go-Abhängigkeit)* | **1** | Offizielles Go-Subrepo, BSD-3-Clause, 0 transitive Abhängigkeiten. |

> **Ergebnis:** **Genau 1 externe Abhängigkeit** (`golang.org/x/sys`, BSD-3-Clause, Apache-2.0-kompatibel), **0 CGO**, **0 transitive Abhängigkeiten**, 100 % reproduzierbar und vollständig per `go test -fuzz` testbar!

---

## 3. Konkrete Schnittstellen & Datenverträge

### 3.1 Lokaler Webhook-Vertrag (`v1`, Unix-Socket `/run/secure-acme-dns/webhook.sock`)

- **Transport & Authentisierung:** Unix-Domain-Socket `0660` (`root:secure-acme-webhook`), Prüfung von `SO_PEERCRED` (erlaubte UID/GID je Profil) + optionales HMAC-Header-Token aus `systemd LoadCredential`. Maximale Body-Größe: **4 KiB**, striktes JSON (`DisallowUnknownFields`).
- **`POST /v1/renew` – Anfrage:**
  ```json
  {
    "protocol_version": 1,
    "profile_id": "web-app-prod",
    "order_id": "7f3c9b2e-4a1d-4e8b-9c2a-1d5f8e3a6b4c",
    "requested_at": "2026-12-13T22:30:00Z",
    "force_reason": null
  }
  ```
  *(Verboten im Request: Domains, DNS-Werte, Schlüssel, Pfade, Shell-Kommandos, Callback-URLs.)*
- **`POST /v1/renew` – Antworten:**
  - `202 Accepted`: Auftrag dauerhaft gespeichert (oder idempotente Wiederholung innerhalb ±90 s).
  - `200 OK`: Profil nicht fällig (keine neue Order ausgelöst).
  - `401/403`: Ungültige UID/Identität oder fremdes Profil (ohne Detail-Leak).
  - `409 Conflict`: Dieselbe `order_id` mit abweichendem Inhalt.
  - `429 Too Many Requests`: Quote/Rate-Limit erreicht (inkl. `Retry-After`).
- **`GET /v1/orders/{order_id}`:** Liefert bereinigten Status (`accepted`, `ordered`, `txt_published`, `dns_verified`, `finalized`, `activated`, `failed`, `cleanup_pending`) + Vorgangsreferenz + Zeitstempel.
- **`GET /v1/health`:** Liefert Prozessstatus, `policy_epoch`, Zeitsynchronisationsstatus, Anzahl ausstehender Bereinigungen (keine Secrets/Kundendaten).
- **`GET /v1/cra-status`, `GET /v1/cra-sbom`, `GET /v1/cra-vex`:** Liefern die eingebaute CRA-Selbstauskunft zu Sicherheit, Versions-/Updatestand, Support-Zeitraum, 3rd-Party-Bibliotheken, SBOM, VEX und Siegel-/Konformitätsstatus (Details & JSON-Schema siehe Abschnitt 3.5).

### 3.1a Strikte JSON-Absicherung (Exakter Vertrag & Format)

Alle ein- und ausgehenden JSON-Nachrichten sowie Konfigurationsdateien unterliegen einem **verbindlichen, maschinenprüfbaren Vertrag** (formale **JSON-Schema-Draft-2020-12-Dateien** unter `schemas/`) und werden ausschließlich über das eigene Paket `internal/jsonstrict` verarbeitet:

1. **Verbindliche Schema-Dateien (`schemas/`):**
   - `schemas/webhook-renew-request.schema.json` (`POST /v1/renew` Anfrage)
   - `schemas/webhook-renew-response.schema.json` (`POST /v1/renew` Antwort & standardisiertes Fehlerobjekt)
   - `schemas/order-status.schema.json` (`GET /v1/orders/{order_id}`)
   - `schemas/profiles-config.schema.json` (`/etc/secure-acme-dns/profiles.json`)
   - `schemas/cra-status.schema.json` (`GET /v1/cra-status` & `secure-acme-cli cra-info --json`)
   - `schemas/release-manifest.schema.json` (`release-manifest.json` für Offline-Update- & Siegelprüfung)
   - `schemas/ppc-nachweis.schema.json` (`ppc-nachweis/1` Siegelbeleg von `ppc-sealservice` / `seals.ppc.at`)
2. **Zero-Tolerance-Laufzeitprüfung (`internal/jsonstrict`):**
   - **Header-Zwang:** Eingehende HTTP-Requests müssen exakt `Content-Type: application/json` (optional `; charset=utf-8`) tragen — sonst `415 Unsupported Media Type`.
   - **Harte Größenlimits (`http.MaxBytesReader`):** Maximal **4 KiB** für Webhook-Requests, maximal **64 KiB** für `profiles.json` — sonst `413 Payload Too Large`.
   - **Keine unbekannten Felder (`DisallowUnknownFields`):** Jedes nicht im Vertrag definierte Feld führt sofort zu `400 Bad Request` (`error_code: "UNKNOWN_FIELD"`).
   - **Ablehnung doppelter Schlüssel (Duplicate-Key-Rejection):** Ein eigener Token-Scanner prüft jedes Objekt auf doppelte Keys und lehnt sie hart ab (verhindert JSON-Parser-Differential-Angriffe).
   - **Genau ein JSON-Dokument (EOF-Check):** Nach dem Dekodieren darf kein weiteres Token folgen (verhindert Trailing-Garbage / JSON-Smuggling).
   - **Tiefen- & Zeichenbegrenzung:** Maximale Verschachtelungstiefe **8**, ausschließlich gültiges UTF-8, keine Steuerzeichen (`< 0x20`).
   - **Exakte Feldvalidierung:**
     - `protocol_version`: exakt `1` (Integer, keine Floats/Strings)
     - `profile_id`: `^[a-z0-9][a-z0-9-]{1,62}$`
     - `order_id`: striktes UUIDv4-Format (`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
     - `requested_at`: striktes RFC-3339-UTC (`Z`-Suffix, Zeitfenster `±90 s` zur Serverzeit)
     - `force_reason`: `null` oder erlaubter Enum-Wert (`"manual_operator"`, `"compromise_rotation"`)
     - DNS-Namen (`dns_names`, `dns_target`): normalisierte Kleinbuchstaben-FQDNs mit abschließendem Punkt, max. 253 Zeichen.
   - **Gehärtete JSON-Antworten:** Feste kanonische Feldstruktur, `Content-Type: application/json; charset=utf-8`, `X-Content-Type-Options: nosniff`, niemals Stacktraces oder interne Go-Fehlermeldungen.
   - **Fuzzing-Pflicht:** `internal/jsonstrict` wird ab Phase 1 mit `go test -fuzz` auf Absturzsicherheit und Vertragstreue getestet.

### 3.2 Profil- & Let’s-Encrypt-Konfiguration (`/etc/secure-acme-dns/profiles.json`)

```json
{
  "schema_version": 1,
  "policy_epoch": 42,
  "letsencrypt": {
    "environment": "staging",
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "acme_profile": "classic",
    "require_ari": true,
    "allow_production_domains": false
  },
  "profiles": [
    {
      "id": "web-app-prod",
      "host_id": "web01.internal",
      "allowed_uid": 998,
      "dns_names": ["app.example.org."],
      "allow_wildcard": false,
      "dns_target": "p7.auth.example.net.",
      "key_algorithm": "ecdsa-p384",
      "escalation_class": "standard",
      "consumer_type": "nginx",
      "consumer_unit": "nginx.service",
      "require_key_approval": false
    }
  ]
}
```
*(Erlaubte `environment`-Werte: `"pebble"` (Labor/CI), `"staging"` (Let’s Encrypt Staging), `"production"` (Let’s Encrypt Produktion). Fremde CA-URLs werden vom Konfigurations-Validator abgelehnt. Erlaubte `consumer_type`-Werte ab `v0.1.0`: `"nginx"`, `"apache"`, `"sedat"` — wobei `"sedat"` wegen der Linux-Landlock-Sandbox inode-erhaltend in `/etc/sedat/tls/{fullchain,privkey}.pem` schreibt und über `sedat --validate` + Admin-Socket/`SIGHUP` neu lädt.)*

### 3.3 Aktuelle Kryptografie & klare Abgrenzung künftiger Änderungen

| Ebene | Verbindliche Umsetzung (ab `v0.1.0`, produktiv mit Let’s Encrypt) | Künftige Änderungen (bewusst **nicht** vorgezogen) |
| :--- | :--- | :--- |
| **1. Internes mTLS (Agent ↔ Aussteller)** | **TLS 1.3 mit `X25519MLKEM768`** (heute nativ in Go ≥ 1.25 `crypto/tls`, 0 Zusatzaufwand) | Künftige PQC-Client-Signaturen erst, wenn Go stdlib stabil verfügbar |
| **2. DNS-Update-Auth (Modus B)** | **TSIG HMAC-SHA-256 / -384** (≥ 256 Bit Schlüssel) | — |
| **3. Let’s Encrypt ACME-Kontoschlüssel (`SignerPort`)** | **`ECDSA P-384`** (je Umgebung getrennt: Staging / Produktion) | Neue Algorithmen erst einbauen, wenn Let’s Encrypt sie produktiv fordert |
| **4. TLS-Endschlüssel (Host)** | **`ECDSA P-384`** (optional `RSA-3072` für Alt-Clients) | Künftige PQC-Endschlüssel (`ML-DSA` / MTC) erst nach produktiver Let’s-Encrypt-Einführung |
| **5. Let’s Encrypt ACME-Protokoll** | Aktuelles **ACME v2 DNS-01 (RFC 8555)** + **ARI (RFC 9773)** + `classic`-Profil | Etwaige künftige Protokoll- oder Profiländerungen von Let’s Encrypt werden bei Bedarf über `LetsEncryptPort` nachgerüstet |

### 3.4 Laufzeitadaptives Eskalations- & Sperrmodell

- **Erneuerungszeitpunkt:** Primär nach **ARI `suggestedWindow`** (zufälliger Punkt im Fenster, persistent gespeichert). Ohne ARI: bei `L ≥ 10 Tage` nach **`B + 2L/3`**, bei `L < 10 Tage` nach **`B + L/2`**.
- **Eskalationsstufen (gemessen am *live ausgelieferten* TLS-Zertifikat per SNI):**
  - **Klasse `standard` (`L ≥ 30 Tage`):** `T−10d` Prüfung 1 → `T−5d` Prüfung 2 → `T−2d` Warnung 1 → `T−1d` Warnung 2 → `T−18h`/`T−12h`/`T−6h` Fehler 1–3 → **`ab T` Sperre**.
  - **Klasse `shortlived` (`L < 30 Tage`, z. B. 160 h / 6-Tage-PQC-MTC):** `T−48h` Prüfung 1 → `T−24h` Warnung 1 → `T−12h` Warnung 2 → `T−6h`/`T−3h`/`T−1h` Fehler 1–3 → **`ab T` Sperre**.
- **Durchsetzung der Sperre ab `T`:** Unabhängiger `secure-acme-guard`-Timer (getrennt vom Agenten) deaktiviert den vHost/Listener-Snippet + Reload, oder optionaler Pure-Go SNI-Gate. DNS-01 und Erneuerung bleiben unberührt.

### 3.5 Vollständige CRA-Schnittstellen, -Dokumente & -Siegel (EU 2024/2847)

Die Software setzt **sämtliche** durch den **EU Cyber Resilience Act (VO (EU) 2024/2847)** geforderten **Schnittstellen**, **Dokumente** und **Siegel / kryptografischen Nachweise** vollständig um. Das Paket `internal/crainfo` bettet alle Nachweisdaten (`go:embed` + Build-Metadaten via `-ldflags`) direkt in alle Binaries (`secure-acme-issuer`, `secure-acme-agent`, `secure-acme-guard`, `secure-acme-cli`) ein.

#### A. Vollständige CRA-Schnittstellen (CLI & HTTP-API)
| Schnittstelle | CRA-Bezug | Zweck & strikt validierte Ausgabe |
| :--- | :--- | :--- |
| `secure-acme-cli cra-info [--json]` | Anhang I & II | Maschinen- oder menschenlesbare Gesamtauskunft (Produkt, Build, Support-/EOL-Zeitraum, Updatestand, Sicherheitsstatus, 3rd-Party-Bibliotheken, SBOM, VEX, Siegel-/Konformitätsstatus). |
| `secure-acme-cli sbom` | Anhang I Teil II (1) | Gibt die exakt zum laufenden Binary gehörende, eingebettete **CycloneDX-1.6-JSON-SBOM** (BSI TR-03183-2) aus. |
| `secure-acme-cli licenses` | Anhang I & SPDX | Gibt die vollständige Lizenzübersicht (`Apache-2.0`, `BSD-3-Clause` für `golang.org/x/sys` & Go-Stdlib) inkl. `NOTICE` aus. |
| `secure-acme-cli vex` | Anhang I Teil II (2) | Gibt das eingebettete **OpenVEX-0.2**-Dokument (JSON) zum Schwachstellenstatus aus. |
| `secure-acme-cli verify-update --manifest <file> --sig <sig>` | Anhang I Teil II (7) | Kryptografische **Offline-Prüfung** gegen ein signiertes `release-manifest.json` + `SHA256SUMS.txt` (kein automatisches Phone-Home, keine Telemetrie!). |
| `secure-acme-cli seal-submit --url https://seals.ppc.at ...` | Art. 28–30 & Integrität | Berechnet lokal SHA-256-Hashes der CRA-Dokumente/Artefakte, reicht sie per HMAC-auth (`POST /v1/hashes`) bei `ppc-sealservice` ein und holt den `ppc-nachweis/1`-Beleg (`GET /v1/nachweis/{hash}`, inkl. `425`/`Retry-After`) in `seals/` ab. |
| `secure-acme-cli verify-seal --seals-dir seals/ --pubkey <file>` | Art. 28–30 & Integrität | Prüft offline (ohne `seals.ppc.at`) Dokument-SHA-256, Merkle-Blatt (`SHA-256(0x00 \|\| mandant \|\| hash)`), RFC-9162-Einschlussbeweis, Ed25519-Checkpoint-Signatur (C2SP `signed-note`), `SHA256SUMS.txt` und Konformitätssiegel-Status. |
| `GET /v1/cra-status` | Anhang I & II | Read-Only-Endpunkt am lokalen Unix-Socket & mTLS-Statusendpunkt (validiert gegen `schemas/cra-status.schema.json`, Positivliste: keine Secrets/Domains/Pfade). |
| `GET /v1/cra-sbom` | Anhang I Teil II (1) | Liefert die eingebettete CycloneDX-1.6-SBOM direkt per HTTP (`application/vnd.cyclonedx+json`). |
| `GET /v1/cra-vex` | Anhang I Teil II (2) | Liefert das eingebettete OpenVEX-0.2-Dokument direkt per HTTP (`application/json`). |
| `GET /v1/cra-seals` | Art. 28–30 & Integrität | Liefert die abgelegten `ppc-nachweis/1`-Siegelbelege (Hash, Log, Index, Checkpoint-Status, Prüfergebnis) als kanonisches JSON. |

#### B. Konkretes JSON-Schema (`schemas/cra-status.schema.json` · `cra-info --json` & `GET /v1/cra-status`)
```json
{
  "schema_version": 1,
  "product": {
    "name": "secure-acme-dns",
    "component": "secure-acme-issuer",
    "version": "0.1.0",
    "git_commit": "0123456789abcdef",
    "build_time": "2026-12-20T10:00:00Z",
    "binary_sha256": "...",
    "go_toolchain": "go1.25.x",
    "cgo_enabled": false,
    "license": "Apache-2.0"
  },
  "support": {
    "support_until": "2028-12-31",
    "security_updates_until": "2028-12-31",
    "update_check_mode": "offline_signed_manifest",
    "last_verified_manifest_version": "0.1.0",
    "update_available": false,
    "security_update_available": false
  },
  "security": {
    "mtls_min_version": "TLS1.3",
    "pqc_kex_group": "X25519MLKEM768",
    "fail_closed": true,
    "strict_json_contract": true,
    "policy_epoch": 42,
    "security_policy_ref": "SECURITY.md",
    "vulnerability_contact": "security@example.invalid"
  },
  "third_party_libraries": [
    {
      "name": "golang.org/x/sys",
      "version": "v0.30.0",
      "purl": "pkg:golang/golang.org/x/sys@v0.30.0",
      "license": "BSD-3-Clause",
      "sha256": "h1:..."
    }
  ],
  "sbom": {
    "format": "CycloneDX",
    "spec_version": "1.6",
    "profile": "BSI-TR-03183-2",
    "embedded": true,
    "sha256": "..."
  },
  "vex": {
    "format": "OpenVEX",
    "spec_version": "0.2.0",
    "embedded": true,
    "known_affected_cves": 0
  },
  "conformity_seal": {
    "cra_regulation": "EU-2024-2847",
    "product_class_assessment": "annex-iii-class-i-candidate",
    "declaration_of_conformity_ref": "docs/cra-konformitaetserklaerung.md",
    "technical_documentation_ref": "docs/cra-technische-dokumentation.md",
    "user_security_instructions_ref": "docs/cra-sicherheitshinweise.md",
    "ce_marking_status": "pre_release_lab",
    "seal_service": "seals.ppc.at",
    "seal_format": "ppc-nachweis/1",
    "sealed_documents_count": 8,
    "seal_verified": true
  }
}
```

#### C. Vollständige CRA-Pflichtdokumente (im Repository, im Release & in jedem `.deb`-Paket)
1. **`SECURITY.md`** – Schwachstellenmeldung, Sicherheitskontakt/PGP, abgestimmte Offenlegung & Meldefristen gem. CRA Art. 14 / ENISA SRP (24 h Frühwarnung, 72 h Bewertung, 14 Tage Abschlussbericht).
2. **`NOTICE`** – Vollständige Urheberrechts- & Drittanbieter-Lizenzhinweise (`Apache-2.0`, `BSD-3-Clause`).
3. **`sbom/cyclonedx-1.6.json`** – Maschinenlesbare SBOM nach **BSI TR-03183-2** (direkte & transitive Abhängigkeiten + Go-Toolchain, PURLs, SPDX-Lizenzen, SHA-256).
4. **`sbom/openvex-0.2.json`** – Maschinenlesbare Schwachstellen-Einordnung (OpenVEX 0.2 / CSAF-kompatibel).
5. **`docs/cra-sicherheitshinweise.md` (CRA Anhang II)** – Menschenlesbare Benutzer- & Betreiberinformationen (Verantwortlicher/Kontakt, Verwendungszweck, sichere Erstkonfiguration, Support-Zeitraum, Offline-Update- & Siegelprüfung, Abruf von SBOM/VEX/Lizenzen, sichere Außerbetriebnahme bei EOL).
6. **`docs/cra-technische-dokumentation.md` (CRA Anhang VII)** – Vollständige technische Dokumentation inkl. Bedrohungs- & Risikobewertung, Zuordnung zu allen Anforderungen aus Anhang I Teil I & II, Test-/Fuzzing-Nachweisen und Architekturbeschreibung.
7. **`docs/cra-konformitaetserklaerung.md` (CRA Anhang V / Art. 28)** – Strukturierte EU-Konformitätserklärung (Vorlage ab Phase 3, final gezeichnet erst bei Produktions-/Marktfreigabe `v1.0.0`).

#### D. CRA-Siegel & Schnittstelle zu `ppc-sealservice` (`https://seals.ppc.at/`, Art. 28–30)
- **Unabhängigkeit & Entkopplung (keine Zirkelabhängigkeit):** `ppc-sealservice` (`https://github.com/WPreier/ppc-sealservice`, Stand `0.2.0`) ist ein eigenständiger Transparenz-Log- & Siegeldienst, der seinerseits TLS-Zertifikate über `secure-acme-dns` beziehen kann. Die Versiegelung der CRA-Dokumente erfolgt daher **strikt entkoppelt** (bei Build/Release oder per `seal-submit`) und **niemals** im kritischen Pfad der ACME-DNS-01-Zertifikatserneuerung.
- **Pure-Go-Adapter `internal/sealclient` (`SealServicePort`, 0 neue Abhängigkeiten):**
  - **Auth:** 4 Pflicht-Header `PPC-Client` (Mandanten-UUID aus `systemd LoadCredential`), `PPC-Zeit` (Unix-Sekunden UTC, ±120 s), `PPC-Nonce` (16–64 Zeichen, einmalig) und `PPC-Signatur` (`HMAC-SHA256` über `METHODE\nPFAD\nPPC-Zeit\nPPC-Nonce\nhex(SHA-256(Rumpf))`).
  - **Einreichen (`POST /v1/hashes`):** Sendet ausschließlich SHA-256-Hashes aller CRA-Dokumente (`SECURITY.md`, `NOTICE`, `cyclonedx-1.6.json`, `openvex-0.2.json`, Anhang II/VII/V-Dokumente, `SHA256SUMS.txt`, `release-manifest.json`) mit `bezug: "secure-acme-dns-<version>"` (idempotent, 0 Dokumentinhalte verlassen das Haus).
  - **Nachweis abholen (`GET /v1/nachweis/{hash}`):** Wartet bei `425 Too Early` gemäß `Retry-After`, speichert den Beleg im Format **`ppc-nachweis/1`** unter `seals/<artefakt>.ppc-nachweis.json` (inkl. RFC-9162-Einschlussbeweis `einschluss`, C2SP-`signed-note`-Checkpoint mit Ed25519 + ML-DSA-65 sowie künftiger Felder `siegel`, `zeitstempel` (eIDAS) und `anker` (Rekor/OpenTimestamps)).
  - **Offline-Prüfung (`secure-acme-cli verify-seal`):** Verifiziert unabhängig von `seals.ppc.at` den Dokument-Hash, das Merkle-Blatt `SHA-256(0x00 || mandant || hash)`, den RFC-9162-Einschlussbeweis gegen die Checkpoint-Wurzel und die Ed25519-Checkpoint-Signatur gegen den lokal gepinnten öffentlichen Schlüssel (`GET /schluessel/`).
- **Build-Herkunft & CE-Kennzeichnung (Art. 29–30):** Deterministischer Build (`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`) mit `SHA256SUMS.txt` und SLSA-Build-Provenance. Die formale CE-Kennzeichnung (`ce_marking_status: "ce_declared"`) wird erst nach vollständiger Konformitätsbewertung (inkl. **CRA Anhang III Klasse I Nr. 9**) in Phase 4 (`v1.0.0`) aktiviert — bis dahin klar als `"pre_release_lab"` ausgewiesen.

---

## 4. Konkrete Repository-Struktur (für die Implementierung)

```text
secure-acme-dns/
├── VERSION                         # Dokumentationsversion (0.0.9)
├── LAB_VERSION                     # Unabhängige Laborversion (0.0.2)
├── CHANGELOG.md                    # Chronologische Versionshistorie
├── LICENSE                         # Apache License 2.0
├── NOTICE                          # Drittanbieter- & Urheberrechtshinweise (CRA/SPDX)
├── SECURITY.md                     # Schwachstellenmeldung, Sicherheitskontakt & ENISA-SRP-Prozess
├── README.md                       # Zentrale Übersicht & Navigations-Index
├── schemas/                        # Formale JSON-Schemas (Draft 2020-12) für alle Verträge
│   ├── webhook-renew-request.schema.json
│   ├── webhook-renew-response.schema.json
│   ├── order-status.schema.json
│   ├── profiles-config.schema.json
│   ├── cra-status.schema.json
│   ├── release-manifest.schema.json
│   └── ppc-nachweis.schema.json
├── sbom/                           # Generierte & ins Binary eingebettete CRA-Artefakte
│   ├── cyclonedx-1.6.json          # Maschinenlesbare SBOM (BSI TR-03183-2)
│   └── openvex-0.2.json            # Schwachstellen-Statusaussagen (OpenVEX)
├── seals/                          # Abgelegte ppc-nachweis/1-Siegelbelege von seals.ppc.at
├── cmd/
│   ├── secure-acme-issuer/         # Aussteller + eingebauter ACME-DNS-Responder (Modus A)
│   ├── secure-acme-agent/          # Host-Agent + lokaler Unix-Socket-Webhook
│   ├── secure-acme-guard/          # Unabhängiger Live-TLS-Prüfer & Ablaufsperre
│   └── secure-acme-cli/            # Bedien-CLI (status, diff-policy, renew, verify, cra-info, sbom, licenses, vex, verify-update, seal-submit, verify-seal)
├── internal/
│   ├── ports/                      # Reine Go-Interfaces (LetsEncrypt, DnsBackend, StateStore, Signer, SealService)
│   ├── jsonstrict/                 # Zero-Tolerance JSON-Vertragsparser (Duplicate-Key, EOF, Limits, Schema-Regeln)
│   ├── acme/                       # Minimaler Pure-Go Let's-Encrypt-Client (RFC 8555 DNS-01 + ARI RFC 9773)
│   ├── dnswire/                    # Minimaler Pure-Go DNS-Wireformat-Encoder/Decoder & TSIG
│   ├── dnsserver/                  # Minimaler autoritativer ACME-DNS-Responder (Modus A)
│   ├── dnsrfc2136/                 # Optionaler RFC-2136 + TSIG Client-Adapter (Modus B)
│   ├── policy/                     # Positivliste, SAN-/Wildcard-Prüfung, policy_epoch, diff-policy
│   ├── store/                      # Atomarer Pure-Go WAL/JSON State-Store + Anti-Rollback
│   ├── webhook/                    # Unix-Socket-Server, SO_PEERCRED, strikter JSON-Vertrag
│   ├── mtls/                       # TLS 1.3 + X25519MLKEM768 Client/Server + Sperrliste
│   ├── renewal/                    # ARI-Scheduler + laufzeitadaptive Eskalations-Engine
│   ├── sealclient/                 # Pure-Go Client & Offline-Prüfer für ppc-sealservice (API v1, ppc-nachweis/1)
│   ├── crainfo/                    # Eingebettete CRA-Schnittstellen, SBOM/VEX, Offline-Update- & Siegelprüfung
│   └── logging/                    # Positivlisten-Logger (Datei + Syslog, Zero-Secret-Leakage)
├── packaging/
│   ├── systemd/                    # Gehärtete .service, .socket, .timer Units (DynamicUser, NoNewPrivileges)
│   └── debian/                     # Reproduzierbares .deb-Packaging (inkl. CRA-Dokumente, SBOM, VEX, Signaturen)
├── tests/
│   └── integration/                # Pebble (LE-Testserver) + lokaler DNS-Responder + End-to-End Webhook-Suite
└── docs/                           # Handbücher & CRA-Pflichtdokumente (Anhang II, Anhang VII, Anhang V)
```

---

## 5. Umsetzungsplan in 4 klaren Phasen (mit Abnahmekriterien)

### Phase 1 – Lauffähiger Kern (Let’s Encrypt DNS-01 + Webhook + Striktes JSON + CRA-Grundgerüst) (`v0.1.0`)
**Ziel:** `acme-dns`-Protokoll-DNS-Server, gesicherter Webhook mit exaktem JSON-Vertrag und die eingebauten CRA-Schnittstellen funktionieren nachweisbar Ende-zu-Ende gegen **Pebble** (offizieller Let’s-Encrypt-Testserver) im Labor.
1. Go-Modul-Gerüst (`CGO_ENABLED=0`, 1 externe Abhängigkeit `golang.org/x/sys`), `internal/ports`, `internal/logging` (Positivliste).
2. **`internal/jsonstrict` & `schemas/`:** Formale JSON-Schemas (Draft 2020-12) und Zero-Tolerance-Parser (Duplicate-Key-Ablehnung, `DisallowUnknownFields`, EOF-Check, Tiefen-/Größenlimits, exakte Feldvalidierung, Fuzz-Tests).
3. **`internal/crainfo` (CRA-Schnittstellen ab Tag 1):** Eingebettete Build-/Versions-/Support-/Siegel-Metadaten, `SECURITY.md`, `NOTICE`, `sbom/cyclonedx-1.6.json` & `sbom/openvex-0.2.json`, CLI `cra-info [--json]`, `sbom`, `licenses`, `vex` sowie `GET /v1/cra-status`, `GET /v1/cra-sbom`, `GET /v1/cra-vex`.
4. `internal/dnswire` + `internal/dnsserver` (Modus A: minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53, nur `SOA`/`NS`/`TXT`, RRL, Fuzz-Tests).
5. `internal/acme` (fokussiert auf **Let’s Encrypt** RFC 8555 DNS-01: `newAccount`, `newOrder`, `dns-01`, `finalize`, `certificate`, `classic`-Profil).
6. `internal/store` (atomarer WAL-Store, Idempotenz für `order_id`, TXT-Referenzzählung für parallele Apex+Wildcard-Orders).
7. `internal/webhook` + `internal/mtls` (Unix-Socket + `SO_PEERCRED`, mTLS 1.3 mit `X25519MLKEM768` zum Aussteller, privater Schlüssel bleibt am Host).
8. **Basis-CI ab Phase 1:** GitHub Actions mit `go test -race`, `go test -fuzz` (für `jsonstrict` & `dnswire`), `govulncheck`, Schema-Validierung, SBOM- & Lizenzprüfung sowie `SHA256SUMS.txt`.
9. **Abnahme `v0.1.0`:** Automatisierter E2E-Test gegen lokales Pebble für **alle drei Labor-Profile (`nginx`, `apache`/`apache2`, `sedat`)**: Webhook mit striktem JSON → CSR am Host → mTLS → TXT im eigenen ACME-DNS-Responder → Pebble validiert DNS-01 → gültiges Zertifikat verbrauchergerecht aktiviert (atomar für `nginx`/`apache`, **inode-erhaltend + Landlock-kompatibel** für `sedat` inkl. `sedat --validate` & Admin-Socket/`SIGHUP`-Reload) → Live-SNI-Verifikation → TXT sauber aufgeräumt + Nachweis aller CRA-CLI-/API-Ausgaben ohne Secret-Leakage.

### Phase 2 – Härtung, Let’s Encrypt ARI, Ablaufstufen, RFC 2136 & CRA-Siegel-/Update-Prüfung (`v0.2.0`)
**Ziel:** Produktionsreife Robustheit für Let’s Encrypt, offline verifizierbarer Updatestand & Siegelprüfung sowie alle P0-Sicherheitskontrollen.
1. Optional `internal/dnsrfc2136` (Modus B: RFC 2136 + TSIG ≥ 256 Bit) + externe Sichtbarkeitsprüfung vor Let’s-Encrypt-Bestätigung.
2. **Let’s Encrypt ARI (RFC 9773)** + `replaces` + laufzeitadaptives Eskalationsmodell (`standard` & `shortlived`) mit steuerbarer Test-Uhr.
3. `secure-acme-guard` (unabhängige Live-SNI-Prüfung & nachweisbare Sperre ab `T` für `nginx` inkl. Wiederanlauf-Test).
4. `diff-policy` (Rechtevergleich vor Profiländerung), `policy_epoch` Anti-Rollback-Prüfung beim Restore & Kontingent-Budgetierung je Domain (Public Suffix).
5. **CRA-Siegel (`ppc-sealservice`) & Update-Prüfung:** `internal/sealclient` (`SealServicePort` für `seals.ppc.at` API v1: HMAC-Auth, `POST /v1/hashes`, `GET /v1/nachweis/{hash}` mit `425`/`Retry-After`), `secure-acme-cli seal-submit`, `verify-seal` (offline RFC-9162-Merkle- & Ed25519-Checkpoint-Prüfung), `verify-update` sowie Nachweis, dass ein Ausfall von `seals.ppc.at` die ACME-Erneuerung niemals blockiert und CRA-Endpunkte/Logs keinerlei Secrets, Domains oder interne Pfade ausgeben.
6. Fehler- & Ausfalltests gegen Pebble (`429`/`5xx`, verlorene Antworten, Crash-Recovery, ungültige Challenge-Antworten).

### Phase 3 – Packaging, vollständige CRA-Dokumente & -Siegel, Security-Audit & Let’s Encrypt Staging (`v0.3.0`)
**Ziel:** Vollständige CRA-Dokumentation, reproduzierbare & signierte Debian/Ubuntu-Pakete, Security-/Fuzzing-Audit und erfolgreicher Pilot gegen Let’s Encrypt Staging.
1. Nachweis der ausgehandelten TLS-1.3-Gruppe `X25519MLKEM768` im internen mTLS-Kanal und Tests gemischter Versionsstände (Agent alt ↔ Aussteller neu und umgekehrt).
2. Gehärtete systemd-Units + reproduzierbare `.deb`-Pakete (Debian 13 / Ubuntu 24.04 LTS) inkl. eingebundener `cyclonedx-1.6.json`, `openvex-0.2.json`, `NOTICE`, `SECURITY.md`, `schemas/`, `SHA256SUMS.txt`, kryptografischer Release-Signatur (`release-manifest.sig`) und SLSA-Build-Provenance-Attestation.
3. **Vollständige CRA-Dokumentation:**
   - `docs/cra-sicherheitshinweise.md` (CRA Anhang II Benutzer- & Sicherheitsinformationen),
   - `docs/cra-technische-dokumentation.md` (CRA Anhang VII Technische Dokumentation & Risikobewertung),
   - `docs/cra-konformitaetserklaerung.md` (Vorlage der EU-Konformitätserklärung nach CRA Anhang V / Art. 28).
4. Ausführliches **Betriebshandbuch** (Installation, Onboarding, Notfall/Widerruf, Backup/Restore, Fehlercode-Katalog).
5. **Staging-Pilot** gegen **Let’s Encrypt Staging** (`acme-staging-v02.api.letsencrypt.org`) auf dedizierter Testdomain.

### Phase 4 – Produktionsfreigabe & CRA-Konformitätssiegel (`v1.0.0`)
**Ziel:** Kontrollierter Produktivstart gegen **Let’s Encrypt Produktion** nach gesonderter Freigabe.
1. Abschließende Rechts-, Betreiber- & CRA-Freigabe: DSGVO-Datenregister, NISG-2026-Einstufung, finale CRA-Konformitätsbewertung (inkl. Anhang III Klasse I Nr. 9), Unterzeichnung von `docs/cra-konformitaetserklaerung.md` (Anhang V) und Aktivierung des Konformitätssiegels (`ce_marking_status` bei etwaiger Marktbereitstellung).
2. Unabhängige Zweitprüfung der Freigabekette, signiertes Release-Manifest (`release-manifest.json` + `release-manifest.sig` + `SHA256SUMS.txt`), schrittweiser Rollout auf echte Profile mit Let’s Encrypt Produktion.

---

## 6. Dokumentations- & Pflegegrundsatz

Jede Phase liefert nicht nur Code und Tests, sondern aktualisiert zwingend:
- die menschenlesbare Architektur- & Betriebsdokumentation unter `docs/`,
- das [Aktivitätsprotokoll](03-aktivitaetsprotokoll.md),
- das [Changelog](../CHANGELOG.md) sowie die zentrale [VERSION](../VERSION)-Datei.
