<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Implementierungsplan v2 – `secure-acme-dns`

> **Version:** `0.0.2` (Planungsstand) · **Stand:** 13.12.2026, Wien (MEZ) · **Lizenz:** [Apache License 2.0](../LICENSE)  
> **Grundlage:** Konsolidiert [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md) mit allen Korrekturen aus dem [Review-Bericht](01-review-bericht-planbewertung.md).  
> **Leitprinzipien:** (1) ACME-DNS funktioniert zuverlässig · (2) Interner Webhook funktioniert zuverlässig · (3) Maximale Sicherheit & Zukunftssicherheit für PQC & CA-Änderungen · (4) Minimale Bibliotheksabhängigkeiten (0 CGO) · (5) Ausführliche, menschenlesbare Dokumentation.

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

---

## 4. Konkrete Repository-Struktur (für die Implementierung)

```text
secure-acme-dns/
├── VERSION                         # Zentrale SemVer-Version (aktuell: 0.0.2)
├── CHANGELOG.md                    # Chronologische Versionshistorie
├── LICENSE                         # Apache License 2.0
├── README.md                       # Zentrale Übersicht & Navigations-Index
├── cmd/
│   ├── secure-acme-issuer/         # Aussteller + eingebauter ACME-DNS-Responder (Modus A)
│   ├── secure-acme-agent/          # Host-Agent + lokaler Unix-Socket-Webhook
│   ├── secure-acme-guard/          # Unabhängiger Live-TLS-Prüfer & Ablaufsperre
│   └── secure-acme-cli/            # Bedien-CLI (status, diff-policy, renew, verify)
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
│   └── logging/                    # Positivlisten-Logger (Datei + Syslog, Zero-Secret-Leakage)
├── packaging/
│   ├── systemd/                    # Gehärtete .service, .socket, .timer Units (DynamicUser, NoNewPrivileges)
│   └── debian/                     # Reproduzierbares .deb-Packaging
├── tests/
│   └── integration/                # Pebble + lokaler DNS-Responder + End-to-End Webhook-Suite
└── docs/                           # Ausführliche menschenlesbare Dokumentation & Handbücher
```

---

## 5. Umsetzungsplan in 4 klaren Phasen (mit Abnahmekriterien)

### Phase 1 – Lauffähiger Kern im Labor (`v0.1.0`)
**Ziel:** Kernziele #1 (ACME-DNS) und #2 (Webhook) funktionieren nachweisbar Ende-zu-Ende gegen **Pebble** im lokalen Labor.
1. Go-Modul-Gerüst (`CGO_ENABLED=0`, 1 externe Abhängigkeit `golang.org/x/sys`), `internal/ports`, `internal/logging` (Positivliste).
2. `internal/dnswire` + `internal/dnsserver` (Modus A: minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53, nur `SOA`/`NS`/`TXT`, RRL, Fuzz-Tests).
3. `internal/acme` (RFC 8555 `newAccount`, `newOrder`, `dns-01`, `finalize`, `certificate`, `meta.profiles`, EAB-Vorbereitung).
4. `internal/store` (atomarer WAL-Store, Idempotenz für `order_id`, TXT-Referenzzählung für parallele Apex+Wildcard-Orders).
5. `internal/webhook` + `internal/mtls` (Unix-Socket + `SO_PEERCRED`, mTLS 1.3 mit `X25519MLKEM768` zum Aussteller, privater Schlüssel bleibt am Host).
6. **Abnahme `v0.1.0`:** Automatisierter E2E-Test gegen lokales Pebble: Webhook-Aufruf → CSR am Host → mTLS zum Aussteller → TXT im eigenen ACME-DNS-Responder → Pebble validiert DNS-01 → gültiges Zertifikat atomar am Host aktiviert → TXT sauber aufgeräumt.

### Phase 2 – Härtung, ARI, Multi-CA, RFC 2136 & Ablaufstufen (`v0.2.0`)
**Ziel:** Produktionsreife Robustheit, CA-Unabhängigkeit und alle P0-Sicherheitskontrollen.
1. `internal/dnsrfc2136` (Modus B: RFC 2136 + TSIG ≥ 256 Bit) + externe Sichtbarkeitsprüfung vor CA-Bestätigung.
2. **ARI (RFC 9773)** + `replaces` + laufzeitadaptives Eskalationsmodell (`standard` & `shortlived`) mit steuerbarer Test-Uhr.
3. `secure-acme-guard` (unabhängige Live-SNI-Prüfung & nachweisbare Sperre ab `T` inkl. Wiederanlauf-Test).
4. `diff-policy` (Rechtevergleich vor Profiländerung), `policy_epoch` Anti-Rollback-Prüfung beim Restore & Kontingent-Budgetierung je Domain (Public Suffix).
5. Multi-CA-Tests (Pebble mit `classic`/`shortlived`, EAB-Simulation, fehlende/geänderte Profile, `429`/`5xx`, verlorene Antworten & Crash-Recovery).

### Phase 3 – PQC-Pilot, Packaging, Security-Audit & Staging (`v0.3.0`)
**Ziel:** PQC-Vorbereitung verifizieren, reproduzierbare Debian/Ubuntu-Pakete bauen, Security- & Fuzzing-Härtung abschließen.
1. `SignerPort`-Vorbereitung für `ML-DSA-44`/`65` & `MTC`-Order-Flow (`202` + `Retry-After`) gegen synthetische Test-CA; Nachweis der ausgehandelten TLS-1.3-Gruppe `X25519MLKEM768`.
2. Gemischte Versionsstände testen (Agent alt ↔ Aussteller neu und umgekehrt).
3. Gehärtete systemd-Units + reproduzierbare `.deb`-Pakete + CycloneDX-SBOM + `SHA256SUMS.txt` + GitHub Actions CI (`go test -race`, `go test -fuzz`, `govulncheck`, Lizenzprüfung).
4. Ausführliches **Betriebshandbuch** (Installation, Onboarding, Notfall/Widerruf, Backup/Restore, Fehlercode-Katalog).
5. **Staging-Pilot** gegen Let’s Encrypt Staging auf dedizierter Testdomain.

### Phase 4 – Produktionsfreigabe (`v1.0.0`)
**Ziel:** Kontrollierter Produktivstart nach gesonderter Freigabe.
1. Rechts- & Betreiber-Checkliste abschließen (DSGVO-Datenregister, NISG-2026-Einstufung, CRA-Rollenklärung, `SECURITY.md` mit vertraulichem Meldekanal).
2. Unabhängige Zweitprüfung der Freigabekette, signiertes Release-Manifest, schrittweiser Rollout auf echte Profile.

---

## 6. Dokumentations- & Pflegegrundsatz

Jede Phase liefert nicht nur Code und Tests, sondern aktualisiert zwingend:
- die menschenlesbare Architektur- & Betriebsdokumentation unter `docs/`,
- das [Aktivitätsprotokoll](03-aktivitaetsprotokoll.md),
- das [Changelog](../CHANGELOG.md) sowie die zentrale [VERSION](../VERSION)-Datei.
