<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Implementierungsplan v2 – `secure-acme-dns`

> **Version:** `0.0.3` (Planungsstand – Startentscheidungen verbindlich & CRA-Selbstauskunft integriert) · **Stand:** 13.12.2026, Wien (MEZ) · **Lizenz:** [Apache License 2.0](../LICENSE)  
> **Autoren:** Wolfgang Preier (Entwickler / Projektleitung) & **Antigravity** (AI Co-Author – Architektur, CRA-Konzept & Dokumentation, kein Maintainer)  
> **Grundlage:** Konsolidiert [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md) mit allen Korrekturen aus dem [Review-Bericht](01-review-bericht-planbewertung.md) und den am 13.12.2026 beschlossenen Vorgaben.  
> **Leitprinzipien:** (1) ACME-DNS funktioniert zuverlässig · (2) Interner Webhook funktioniert zuverlässig · (3) Maximale Sicherheit & Zukunftssicherheit für PQC & CA-Änderungen · (4) Minimale Bibliotheksabhängigkeiten (0 CGO) · (5) Ausführliche, menschenlesbare Dokumentation · (6) Eingebaute CRA-Selbstauskunft (Sicherheit, Updatestand, 3rd-Party-Bibliotheken) ab Phase 1.

---

## 0. Verbindliche Startentscheidungen (beschlossen am 13.12.2026)

Die fünf Startentscheidungen aus dem [Review-Bericht](01-review-bericht-planbewertung.md) wurden am 13.12.2026 verbindlich festgelegt und bilden die feste Basis für die Implementierung ab `v0.1.0`:

| # | Bereich | Verbindlicher Beschluss |
| :-: | :--- | :--- |
| **1** | **Programmiersprache & Dependencies** | **Go ≥ 1.25**, `CGO_ENABLED=0`, statische reproduzierbare Binaries, genau **1 externe Abhängigkeit** (`golang.org/x/sys`, BSD-3-Clause, 0 transitive Abhängigkeiten). |
| **2** | **DNS-Betriebsmodus** | **Modus A** (eingebauter minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53) in `v0.1.0`; **Modus B** (RFC 2136 + TSIG ≥ 256 Bit) direkt danach in `v0.2.0` hinter demselben `DnsBackendPort`. |
| **3** | **Host-Root & Schlüsselwechsel** | Für normale Profile darf der Host-Agent im regulären Erneuerungsfenster einen neuen Endschlüssel generieren; für besonders schützenswerte Profile greift optionales Key-Pinning / manuelle Freigabe (`require_key_approval: true`). |
| **4** | **Erster Ziel-Verbraucher** | **`nginx` auf Debian 13 / Ubuntu 24.04 LTS**, abgesichert durch einen unabhängigen `secure-acme-guard`-Timer für die nachweisbare Ablaufsperre ab `T`. |
| **5** | **Betreiber-/Rechtsrolle & CRA** | Zunächst interner Eigenbetrieb / Labor bis `v1.0.0` (parallele NISG-2026- & CRA-Prüfung vor Dritt-/Marktbereitstellung). Unabhängig davon werden alle **CRA-Selbstauskunfts-, SBOM-, VEX- und Update-Nachweisfunktionen von Anfang an („CRA-by-Design“) ab Phase 1 (`v0.1.0`) fest in die Software eingebaut** (siehe Abschnitt 3.5). |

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
│           │ Ports (strikt austauschbar)                      │           │
│           │  • CaProviderPort  (ACME RFC 8555 + ARI + EAB)   │           │
│           │  • DnsBackendPort  (Modus A / Modus B)           │           │
│           │  • StateStorePort  (Atomarer Pure-Go WAL-Store)  │           │
│           │  • SignerPort      (ECDSA-P384 / RSA / ML-DSA)   │           │
│           └──────────────┬────────────────────┬──────────────┘           │
└──────────────────────────┼────────────────────┼──────────────────────────┘
                           │                    │
         HTTPS (nur ausgehend)         UDP/TCP 53 (Modus A) oder
         ACME-CA (LE, GTS, ZeroSSL,    RFC 2136 + TSIG (Modus B)
         Pebble, interne CA)                    │
                           ▼                    ▼
                  [Öffentliche CA]   [Delegierte Validierungszone]
                  liest TXT aus      z. B. auth.example.net
                  öffentlichem DNS   (_acme-challenge.app.example.org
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
| **X.509, CSR, ECDSA/RSA/Ed25519** | Go `crypto/x509`, `crypto/ecdsa`, `crypto/rsa`, `crypto/ed25519` | **0** | Keine eigene Kryptografie; Go 1.27+ ergänzt `ML-DSA` direkt in stdlib. |
| **ACME v2 + ARI + EAB** | Eigenes kompaktes Paket `internal/acme` (~600 LOC auf Go-Stdlib) | **0** | Volle Kontrolle über RFC 8555, RFC 9773 (ARI), EAB, `meta.profiles`, künftige MTC-Antworten (`202` + Landmark). |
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
- **`GET /v1/cra-status`:** Liefert die eingebaute CRA-Selbstauskunft zu Sicherheit, Versions-/Updatestand, Support-Zeitraum, 3rd-Party-Bibliotheken und VEX-Status (Details & JSON-Schema siehe Abschnitt 3.5).

### 3.2 Profil- & CA-Konfiguration (`/etc/secure-acme-dns/profiles.json`)

```json
{
  "schema_version": 1,
  "policy_epoch": 42,
  "ca_providers": {
    "le-staging": {
      "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
      "acme_profile": "classic",
      "require_ari": true,
      "eab_credential_name": null,
      "allow_production_domains": false
    }
  },
  "profiles": [
    {
      "id": "web-app-prod",
      "host_id": "web01.internal",
      "allowed_uid": 998,
      "ca_provider": "le-staging",
      "dns_names": ["app.example.org."],
      "allow_wildcard": false,
      "dns_target": "p7.auth.example.net.",
      "key_algorithm": "ecdsa-p384",
      "escalation_class": "standard",
      "consumer_unit": "nginx-web-app.service",
      "require_key_approval": false
    }
  ]
}
```

### 3.3 Krypto-Agilität & PQC-Vorbereitung (4 + 2 Ebenen)

| Ebene | Standard ab `v0.1.0` | Zukunft / PQC-Pfad (vorbereitet über Ports) |
| :--- | :--- | :--- |
| **1. Internes mTLS (Agent ↔ Aussteller)** | TLS 1.3 mit **`X25519MLKEM768`** (aktiv ab Tag 1!) | Reine PQC-Signatur-Identitäten (`ML-DSA-65`), sobald Go stdlib stabil |
| **2. DNS-Update-Auth (Modus B)** | **TSIG HMAC-SHA-256 / -384** (≥ 256 Bit Schlüssel = PQC-resistent) | Optional DoT/WireGuard-Tunnel zum Primärserver |
| **3. ACME-Kontoschlüssel (`SignerPort`)** | `ECDSA P-384` (pro Bereich & Umgebung getrennt) | `ML-DSA-44` (RFC 9964, LE Staging seit 12/2026) über `KeyAlgorithm` umschaltbar |
| **4. TLS-Endschlüssel (Host)** | `ECDSA P-384` (oder `RSA-3072` bei Alt-Clients) | `ML-DSA-44`/`65` (RFC 9881) nach CA- & Client-Freigabe |
| **5. CA-Nachweis / Zertifikatsformat** | X.509v3-Kette | **MTC / PLANTS-Entwurf** (`202` + `Retry-After` für Landmark-Nachweis ohne Doppelorder) |
| **6. Multi-CA & CA-Änderungen** | `CaProviderPort` mit `meta.profiles`, **EAB (RFC 8555 §7.3.4)**, **ARI (RFC 9773)** | Neue CA oder Laufzeitänderung = Konfigurations-Update + Offline-Testfall, 0 Code-Umbau |

### 3.4 Laufzeitadaptives Eskalations- & Sperrmodell

- **Erneuerungszeitpunkt:** Primär nach **ARI `suggestedWindow`** (zufälliger Punkt im Fenster, persistent gespeichert). Ohne ARI: bei `L ≥ 10 Tage` nach **`B + 2L/3`**, bei `L < 10 Tage` nach **`B + L/2`**.
- **Eskalationsstufen (gemessen am *live ausgelieferten* TLS-Zertifikat per SNI):**
  - **Klasse `standard` (`L ≥ 30 Tage`):** `T−10d` Prüfung 1 → `T−5d` Prüfung 2 → `T−2d` Warnung 1 → `T−1d` Warnung 2 → `T−18h`/`T−12h`/`T−6h` Fehler 1–3 → **`ab T` Sperre**.
  - **Klasse `shortlived` (`L < 30 Tage`, z. B. 160 h / 6-Tage-PQC-MTC):** `T−48h` Prüfung 1 → `T−24h` Warnung 1 → `T−12h` Warnung 2 → `T−6h`/`T−3h`/`T−1h` Fehler 1–3 → **`ab T` Sperre**.
- **Durchsetzung der Sperre ab `T`:** Unabhängiger `secure-acme-guard`-Timer (getrennt vom Agenten) deaktiviert den vHost/Listener-Snippet + Reload, oder optionaler Pure-Go SNI-Gate. DNS-01 und Erneuerung bleiben unberührt.

### 3.5 Eingebaute CRA-Konformitäts- & Sicherheitsauskunft (EU 2024/2847)

Damit die Software bereits ab Phase 1 (**CRA-by-Design**) alle nach dem **EU Cyber Resilience Act (VO (EU) 2024/2847, Anhang I Teil I & II sowie Anhang II)** geforderten Informationen zu **Sicherheit**, **Updatestand / Support-Zeitraum** und **Drittanbieter-Bibliotheken (SBOM & VEX)** aus sich heraus bereitstellen kann, wird das Paket `internal/crainfo` fest in alle Binaries (`secure-acme-issuer`, `secure-acme-agent`, `secure-acme-guard`, `secure-acme-cli`) eingebettet (`go:embed` + Build-Metadaten via `-ldflags`).

#### Abgedeckte CRA-Pflichtangaben direkt aus der laufenden Software
1. **Sicherheitsstatus & Sicherheitskonfiguration (Anhang I Teil I & Anhang II):**
   - Aktive Sicherheitsmerkmale (TLS 1.3 + `X25519MLKEM768` aktiv, `CGO_ENABLED=0`, Fail-Closed-Konfigurationsstatus, aktuelle `policy_epoch`, aktive Härtung/Sandboxing).
   - Verweis auf die Sicherheits- & Meldeinformationen (`SECURITY.md`, verantwortungsvolle Schwachstellenmeldung, Fristenorientierung an CRA Art. 14 / ENISA SRP: 24 h Frühwarnung, 72 h Erstbewertung, 14 Tage Abschlussbericht).
2. **Versions-, Build- & Updatestand inkl. Support-Zeitraum (Anhang I Teil II & Anhang II):**
   - Exakte Software-Version (`SemVer`), Git-Commit-Hash, Build-Zeitpunkt, Go-Toolchain-Version, SHA-256-Prüfsumme des Binaries, verbindliches **Support-Ende (`support_until`)** und **Sicherheitsupdate-Ende (`security_updates_until`)**.
   - **Kein automatisches Phone-Home / keine Telemetrie:** Die Software baut niemals ungefragt Verbindungen zu Update-Servern auf. Der Updatestand wird entweder **offline** durch kryptografische Prüfung gegen ein signiertes `release-manifest.json` + `SHA256SUMS.txt` ermittelt (`secure-acme-cli verify-update`) oder optional explizit durch den Betreiber ausgelöst.
3. **Drittanbieter-Bibliotheken, SBOM, Lizenzen & VEX (Anhang I Teil II):**
   - **Eingebettete CycloneDX-≥-1.6-SBOM** (konform zu **BSI TR-03183-2**) direkt im Binary (`go:embed`), inklusive Go-Standardbibliothek/Toolchain und sämtlicher direkter und transitiver Drittanbieter-Bibliotheken (aktuell genau `golang.org/x/sys`) mit PURL, exakter Version, SPDX-Lizenz und SHA-256-Hash.
   - **Eingebetteter OpenVEX-0.2-Status** (CSAF-/VEX-kompatible Einordnung bekannter Schwachstellen, z. B. `not_affected` mit Begründung) sowie vollständige Lizenz- & `NOTICE`-Ausgabe.

#### Verbindliche CLI- & API-Schnittstellen für CRA-Auskunft
| Schnittstelle | Zweck & Ausgabe |
| :--- | :--- |
| `secure-acme-cli cra-info [--json]` | Menschen- oder maschinenlesbare Gesamtauskunft: Version, Build, Support-Zeitraum, Updatestand, Sicherheitsstatus, Liste aller 3rd-Party-Bibliotheken, VEX-Zusammenfassung & Sicherheitskontakt. |
| `secure-acme-cli sbom` | Gibt die exakt zum laufenden Binary gehörende, eingebettete **CycloneDX-1.6-JSON-SBOM** auf `stdout` aus. |
| `secure-acme-cli licenses` | Gibt die vollständige Lizenzübersicht (`Apache-2.0`, `BSD-3-Clause` für `golang.org/x/sys` & Go-Stdlib) inkl. `NOTICE` aus. |
| `secure-acme-cli vex` | Gibt das eingebettete **OpenVEX-0.2**-Dokument (JSON) aus. |
| `secure-acme-cli verify-update --manifest <file> --sig <sig>` | Offline-Verifikation eines signierten Release-Manifests (`release-manifest.json` + `SHA256SUMS.txt`) zur Prüfung auf verfügbare Sicherheitsupdates ohne Netzwerkzwang. |
| `GET /v1/cra-status` | Read-Only-Endpunkt am lokalen Unix-Socket & mTLS-Statusendpunkt mit demselben JSON-Schema (strenge Positivliste: **keine** Secrets, **keine** Domains/Kundendaten, **keine** internen Pfade). |

#### Konkretes JSON-Schema (`secure-acme-cli cra-info --json` & `GET /v1/cra-status`)
```json
{
  "schema_version": 1,
  "product": {
    "name": "secure-acme-dns",
    "component": "secure-acme-issuer",
    "version": "0.1.0",
    "git_commit": "0123456789abcdef",
    "build_time": "2026-12-20T10:00:00Z",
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
  }
}
```

#### Begleitende CRA-Pflichtdokumente & Klassen-Hinweis
- **`SECURITY.md`:** Verbindlicher Meldekanal, PGP-/Kontaktangaben, Bearbeitungs- und Meldefristen (orientiert an CRA Art. 14 / ENISA SRP: 24 h / 72 h / 14 Tage).
- **`docs/cra-sicherheitshinweise.md` (CRA Anhang II):** Menschenlesbare Benutzer- & Betreiberinformationen (Verantwortlicher/Kontakt, bestimmungsgemäßer Gebrauch, sichere Erstkonfiguration, Support-Zeitraum, Offline-Update-Verifikation, Abruf von SBOM/VEX/Lizenzen, sichere Außerbetriebnahme bei EOL).
- **`NOTICE` & `sbom/`:** Vollständige Lizenzhinweise (`NOTICE`), erzeugte `sbom/cyclonedx-1.6.json`, `sbom/openvex-0.2.json` und `SHA256SUMS.txt` werden sowohl im Repository/Release als auch in jedem `.deb`-Paket ausgeliefert.
- **Hinweis zu CRA Anhang III Klasse I:** Da Komponenten zur Zertifikats- und Schlüsselverwaltung bei kommerzieller Marktbereitstellung unter **CRA Anhang III Klasse I Nr. 9** fallen können, wird die technische Dokumentation (Anhang VII) sowie die Open-Source-Steward-Einordnung (Art. 32(5)) in Phase 3/4 sauber vorbereitet.

---

## 4. Konkrete Repository-Struktur (für die Implementierung)

```text
secure-acme-dns/
├── VERSION                         # Zentrale SemVer-Version (aktuell: 0.0.3)
├── CHANGELOG.md                    # Chronologische Versionshistorie
├── LICENSE                         # Apache License 2.0
├── NOTICE                          # Drittanbieter- & Urheberrechtshinweise (CRA/SPDX)
├── SECURITY.md                     # Schwachstellenmeldung, Sicherheitskontakt & ENISA-SRP-Prozess
├── README.md                       # Zentrale Übersicht & Navigations-Index
├── sbom/                           # Generierte & ins Binary eingebettete CRA-Artefakte
│   ├── cyclonedx-1.6.json          # Maschinenlesbare SBOM (BSI TR-03183-2)
│   └── openvex-0.2.json            # Schwachstellen-Statusaussagen (OpenVEX)
├── cmd/
│   ├── secure-acme-issuer/         # Aussteller + eingebauter ACME-DNS-Responder (Modus A)
│   ├── secure-acme-agent/          # Host-Agent + lokaler Unix-Socket-Webhook
│   ├── secure-acme-guard/          # Unabhängiger Live-TLS-Prüfer & Ablaufsperre
│   └── secure-acme-cli/            # Bedien-CLI (status, diff-policy, renew, verify, cra-info, sbom, licenses, vex, verify-update)
├── internal/
│   ├── ports/                      # Reine Go-Interfaces (CaProvider, DnsBackend, StateStore, Signer)
│   ├── acme/                       # Minimaler Pure-Go ACME-v2-, ARI- & EAB-Client
│   ├── dnswire/                    # Minimaler Pure-Go DNS-Wireformat-Encoder/Decoder & TSIG
│   ├── dnsserver/                  # Minimaler autoritativer ACME-DNS-Responder (Modus A)
│   ├── dnsrfc2136/                 # RFC-2136 + TSIG Client-Adapter (Modus B)
│   ├── policy/                     # Positivliste, SAN-/Wildcard-Prüfung, policy_epoch, diff-policy
│   ├── store/                      # Atomarer Pure-Go WAL/JSON State-Store + Anti-Rollback
│   ├── webhook/                    # Unix-Socket-Server, SO_PEERCRED, striktes JSON-Schema
│   ├── mtls/                       # TLS 1.3 + X25519MLKEM768 Client/Server + Sperrliste
│   ├── renewal/                    # ARI-Scheduler + laufzeitadaptive Eskalations-Engine
│   ├── crainfo/                    # Eingebettete CRA-Selbstauskunft (SBOM, VEX, Lizenzen, Support/Update-Verifikation)
│   └── logging/                    # Positivlisten-Logger (Datei + Syslog, Zero-Secret-Leakage)
├── packaging/
│   ├── systemd/                    # Gehärtete .service, .socket, .timer Units (DynamicUser, NoNewPrivileges)
│   └── debian/                     # Reproduzierbares .deb-Packaging (inkl. SBOM, VEX, NOTICE, SECURITY.md)
├── tests/
│   └── integration/                # Pebble + lokaler DNS-Responder + End-to-End Webhook-Suite
└── docs/                           # Ausführliche menschenlesbare Dokumentation, CRA-Hinweise & Handbücher
```

---

## 5. Umsetzungsplan in 4 klaren Phasen (mit Abnahmekriterien)

### Phase 1 – Lauffähiger Kern im Labor + CRA-Grundgerüst (`v0.1.0`)
**Ziel:** Kernziele #1 (ACME-DNS), #2 (Webhook) und die eingebaute CRA-Selbstauskunft funktionieren nachweisbar Ende-zu-Ende gegen **Pebble** im lokalen Labor.
1. Go-Modul-Gerüst (`CGO_ENABLED=0`, 1 externe Abhängigkeit `golang.org/x/sys`), `internal/ports`, `internal/logging` (Positivliste).
2. **`internal/crainfo` (CRA-by-Design ab Tag 1):** Eingebettete Build-/Versions-/Support-Metadaten, `SECURITY.md`, `NOTICE`, erste `sbom/cyclonedx-1.6.json` & `sbom/openvex-0.2.json`, CLI-Befehle `cra-info [--json]`, `sbom`, `licenses`, `vex` sowie Endpunkt `GET /v1/cra-status`.
3. `internal/dnswire` + `internal/dnsserver` (Modus A: minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53, nur `SOA`/`NS`/`TXT`, RRL, Fuzz-Tests).
4. `internal/acme` (RFC 8555 `newAccount`, `newOrder`, `dns-01`, `finalize`, `certificate`, `meta.profiles`, EAB-Vorbereitung).
5. `internal/store` (atomarer WAL-Store, Idempotenz für `order_id`, TXT-Referenzzählung für parallele Apex+Wildcard-Orders).
6. `internal/webhook` + `internal/mtls` (Unix-Socket + `SO_PEERCRED`, mTLS 1.3 mit `X25519MLKEM768` zum Aussteller, privater Schlüssel bleibt am Host).
7. **Basis-CI ab Phase 1:** GitHub Actions mit `go test -race`, `govulncheck`, SBOM- & Lizenzprüfung sowie `SHA256SUMS.txt`.
8. **Abnahme `v0.1.0`:** Automatisierter E2E-Test gegen lokales Pebble (Webhook → CSR am Host → mTLS → TXT im eigenen ACME-DNS-Responder → Pebble validiert DNS-01 → gültiges Zertifikat atomar für `nginx` aktiviert → TXT sauber aufgeräumt) + Nachweis, dass `secure-acme-cli cra-info --json` und `GET /v1/cra-status` vollständige Sicherheits-, Support-, SBOM- und 3rd-Party-Daten ohne Secret-Leakage liefern.

### Phase 2 – Härtung, ARI, Multi-CA, RFC 2136, Ablaufstufen & Offline-Update-Prüfung (`v0.2.0`)
**Ziel:** Produktionsreife Robustheit, CA-Unabhängigkeit, offline verifizierbarer Updatestand und alle P0-Sicherheitskontrollen.
1. `internal/dnsrfc2136` (Modus B: RFC 2136 + TSIG ≥ 256 Bit) + externe Sichtbarkeitsprüfung vor CA-Bestätigung.
2. **ARI (RFC 9773)** + `replaces` + laufzeitadaptives Eskalationsmodell (`standard` & `shortlived`) mit steuerbarer Test-Uhr.
3. `secure-acme-guard` (unabhängige Live-SNI-Prüfung & nachweisbare Sperre ab `T` für `nginx` inkl. Wiederanlauf-Test).
4. `diff-policy` (Rechtevergleich vor Profiländerung), `policy_epoch` Anti-Rollback-Prüfung beim Restore & Kontingent-Budgetierung je Domain (Public Suffix).
5. **CRA-Updatestand & Leak-Tests:** `secure-acme-cli verify-update` (kryptografische Offline-Prüfung gegen signiertes `release-manifest.json` ohne Phone-Home) sowie automatisierte Negativtests, dass `/v1/cra-status` und Logs keinerlei Secrets, Domains oder interne Pfade ausgeben.
6. Multi-CA-Tests (Pebble mit `classic`/`shortlived`, EAB-Simulation, fehlende/geänderte Profile, `429`/`5xx`, verlorene Antworten & Crash-Recovery).

### Phase 3 – PQC-Pilot, Packaging, CRA-Anhang-II-Doku, Security-Audit & Staging (`v0.3.0`)
**Ziel:** PQC-Vorbereitung verifizieren, reproduzierbare Debian/Ubuntu-Pakete inkl. CRA-Artefakten bauen, Security- & Fuzzing-Härtung abschließen.
1. `SignerPort`-Vorbereitung für `ML-DSA-44`/`65` & `MTC`-Order-Flow (`202` + `Retry-After`) gegen synthetische Test-CA; Nachweis der ausgehandelten TLS-1.3-Gruppe `X25519MLKEM768`.
2. Gemischte Versionsstände testen (Agent alt ↔ Aussteller neu und umgekehrt).
3. Gehärtete systemd-Units + reproduzierbare `.deb`-Pakete (Debian 13 / Ubuntu 24.04 LTS) inkl. eingebundener `cyclonedx-1.6.json`, `openvex-0.2.json`, `NOTICE`, `SECURITY.md` und `SHA256SUMS.txt` + erweiterte CI (`go test -fuzz`, SBOM-Diff-Prüfung, VEX-Aktualitätsprüfung).
4. Ausführliches **Betriebshandbuch** (Installation, Onboarding, Notfall/Widerruf, Backup/Restore, Fehlercode-Katalog) und vollständige **CRA-Benutzerinformationen** (`docs/cra-sicherheitshinweise.md` nach CRA Anhang II).
5. **Staging-Pilot** gegen Let’s Encrypt Staging auf dedizierter Testdomain.

### Phase 4 – Produktionsfreigabe (`v1.0.0`)
**Ziel:** Kontrollierter Produktivstart nach gesonderter Freigabe.
1. Rechts- & Betreiber-Checkliste abschließen (DSGVO-Datenregister, NISG-2026-Einstufung, abschließende CRA-Konformitätsbewertung inkl. Prüfung auf Anhang III Klasse I Nr. 9 & technische Dokumentation nach Anhang VII bei etwaiger Dritt-/Marktbereitstellung).
2. Unabhängige Zweitprüfung der Freigabekette, signiertes Release-Manifest (`release-manifest.json` + Signatur + `SHA256SUMS.txt`), schrittweiser Rollout auf echte Profile.

---

## 6. Dokumentations- & Pflegegrundsatz

Jede Phase liefert nicht nur Code und Tests, sondern aktualisiert zwingend:
- die menschenlesbare Architektur- & Betriebsdokumentation unter `docs/`,
- das [Aktivitätsprotokoll](03-aktivitaetsprotokoll.md),
- das [Changelog](../CHANGELOG.md) sowie die zentrale [VERSION](../VERSION)-Datei.
