<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Review-Bericht: Bewertung des vorliegenden Plans (`secure-acme-dns`)

> **Stand:** 15.12.2026, Wien (MEZ) · **Repository-Stand:** `main` @ `e445b5c` (Ausgangsplan `0.0.1`) · **Zielversion:** `0.0.5` (inkl. CRA-Vollausbau, striktem JSON-Vertrag & Let’s-Encrypt-Fokus)  
> **Geprüfte Unterlagen:** [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md), [docs/ki-reviewpaket.md](ki-reviewpaket.md), [README.md](../README.md), [LICENSE](../LICENSE)  
> **Autoren dieses Berichts:** Wolfgang Preier (Auftraggeber / Entwickler) & **Antigravity** (AI Co-Author – KI-Review & Plan-Konsolidierung, kein Maintainer)  
> **Hinweis zur Urheberschaft des Ausgangsplans:** In der Anfrage wurde der bestehende Plan als „Grok-Plan“ bezeichnet; in den Dateien selbst (`README.md`, `ki-reviewpaket.md`, `secure-acme-dns.plan.md`) ist als KI-Coautor **GPT-6.3 Astra** eingetragen. Dieser Bericht bewertet sachlich den tatsächlich im Repository vorhandenen Plan.

---

## 1. Gesamtbewertung auf einen Blick (Management-Summary)

Der vorliegende Plan ist auf **Governance-, Compliance- und Sicherheitskonzept-Ebene außergewöhnlich gründlich**, weist aber **mehrere zentrale architektonische Widersprüche, Praxis-Lücken und Umsetzungsblocker** auf, die insbesondere Ihren vier Kernzielen entgegenstehen:

1. **ACME-DNS muss zuverlässig funktionieren**
2. **Interner sicherer Webhook muss zuverlässig funktionieren**
3. **Maximal sicher und zukunftsfähig für PQC & CA-Änderungen**
4. **So wenig Bibliotheksabhängigkeiten wie möglich & ausführliche, menschenlesbare Dokumentation**

| Prüfbereich | Bewertung | Kurzfazit |
| :--- | :---: | :--- |
| **Sicherheitsmodell & Vertrauensgrenzen** | 🟢 Sehr stark | Klare Trennung Host ↔ Aussteller, privater Schlüssel bleibt am Host, kein freier Domain-/TXT-Eingriff per Webhook. |
| **CA-Laufzeiten, ARI & PQC-Wissen** | 🟢 Sehr stark | Exakte Trennung von `classic` (90→64→45 d), `tlsserver`, `shortlived`, ARI (RFC 9773) und 4 PQC-Ebenen. |
| **Konsistenz zum Nutzerwunsch („eigener ACME-DNS-Server“)** | 🔴 Widerspruch | Plan schließt eigenen DNS-Server kategorisch aus und setzt BIND/RFC-2136 voraus — passt nicht zu Betreibern ohne eigenen BIND. |
| **Minimale Bibliotheksabhängigkeiten** | 🔴 Widerspruch | Plan schlägt `mattn/go-sqlite3` (CGO/C-Compiler/`libsqlite3`) + 5+ externe Pakete vor — widerspricht Zero-Bloat & reproduzierbaren Builds. |
| **Praxistauglichkeit der lokalen Ablaufsperre** | 🟠 Lücke | Verlangt harte Selbstabschaltung des TLS-Verbrauchers ab `T` auch ohne Agent — Standard-Server (nginx/HAProxy/Apache) können das nicht nativ. |
| **PQC-Kurzzeit-Zukunft (`mtcshortlived`, 6 Tage)** | 🟠 Widerspruch | Starre `T−10d`-Prüfstufe schließt `shortlived` (160 h) und künftige 6-Tage-PQC-MTCs faktisch aus dem Regelbetrieb aus. |
| **Technische Umsetzungsreife (API/Schemas/Code-Struktur)** | 🟠 Unvollständig | Fast 90 KB Prosa, aber kein konkretes JSON-Schema, kein Datenmodell, kein Multi-CA/EAB-Support, keine Modulstruktur. |
| **Machbarkeit für `0.0.1` / 1-Entwickler-Projekt** | 🟠 Überladen | Forderungen wie 2. Freigabeperson, 1.000 Profile / 100 Hosts, 2 Labor-DNS-Server & volle Register blockieren den ersten lauffähigen Prototyp. |

---

## 2. Was der Ausgangsplan bereits sehr gut löst (Beibehalten!)

1. **Saubere Rollen- & Schlüssel-Trennung:** Der private TLS-Endschlüssel verlässt niemals den Ziel-Host; Hosts erhalten weder DNS-Zugangsdaten noch ACME-Kontoschlüssel.
2. **Aussteller berechnet die DNS-01-Challenge selbst:** Ein kompromittierter Host kann keine beliebigen TXT-Werte oder Wildcards einschleusen, weil der Aussteller die ACME-Order führt und ausschließlich gegen feste Profile prüft.
3. **CNAME-Delegation auf dedizierte Validierungszone:** `_acme-challenge.<domain>` zeigt per CNAME auf eine isolierte Validierungszone; die produktive Stammzone bleibt unberührt.
4. **Bereinigte, datensparsame Protokollierung:** Strikte Positivliste für Events/Syslog ohne Secrets, Token, Roh-Payloads oder personenbezogene Daten.
5. **Realistische PQC- & Rechts-Einordnung:** Kein Hype („wir machen sofort PQC-Zertifikate“), sondern saubere Trennung zwischen Kontoschlüssel (`ML-DSA-44`), Endschlüssel, CA-Nachweis (`MTC`/PLANTS) und TLS-Schlüsselaustausch (`X25519MLKEM768`); realistische Einordnung von DSGVO, NISG 2026 und CRA.

---

## 3. Detaillierte Befunde: Widersprüche, Lücken & Ungenauigkeiten

### Befund #1 (P0 · Widerspruch) – „Eigener ACME-DNS-Server“ vs. „kein eigener DNS-Server“
- **Fundstelle:** Ausgangsplan Einleitung (S. 1), Abschnitt 3 & Abschnitt 5.
- **Problem:** Das Repository heißt `secure-acme-dns` und Ihr ausdrückliches Ziel ist ein **sicherer ACME-DNS-Server mit internem sicheren Webhook**. Der Ausgangsplan schließt einen eigenen DNS-Server jedoch kategorisch aus und verlangt einen vorhandenen autoritativen Server mit RFC 2136 + TSIG + namensbezogener `update-policy` (z. B. BIND). Gleichzeitig sperrt der Plan Provider-APIs mit breiten „Zone Edit“-Tokens.
- **Auswirkung:** Wer keinen eigenen BIND-Server betreibt (sondern normale DNS-Provider wie Hetzner, Cloudflare, nic.at, Route53), kann das System laut Ausgangsplan überhaupt nicht produktiv betreiben.
- **Lösung im neuen Plan:** Austauschbare **`DnsBackendPort`-Schnittstelle** mit **zwei gleichwertigen Modi**:
  1. **Modus A (Standard für Standalone): Eingebauter minimaler autoritativer ACME-DNS-Responder** (UDP/TCP 53) exklusiv für die delegierte Validierungszone (`auth.example.net`). Beantwortet ausschließlich `SOA`, `NS` und gezielt freigegebene `TXT`-Einträge (keine Rekursion, RRL/Rate-Limiting, ~400 Zeilen Pure-Go-Code, 0 Risiko für die Hauptzone).
  2. **Modus B (Enterprise/Bestand): RFC-2136 + TSIG Adapter** für vorhandene BIND-/Knot-DNS-Server.

### Befund #2 (P0 · Widerspruch) – Abhängigkeits-Bloat & CGO (`mattn/go-sqlite3`)
- **Fundstelle:** Ausgangsplan Abschnitt 3 („Abhängigkeiten“ & „Auftragszustand“) vs. Abschnitt 10 („Reproduzierbare Builds“).
- **Problem:** Der Plan empfiehlt `github.com/mattn/go-sqlite3` (erzwingt **CGO**, C-Compiler, dynamisches Linken gegen System-`libsqlite3`) sowie `acmez/v3`, `codeberg.org/miekg/dns`, IDNA-, Public-Suffix- und `x/sys`-Pakete.
- **Auswirkung:** CGO zerstört einfache, deterministische, statische Builds, erschwert Cross-Compilation, holt C-Memory-Safety-Risiken in den sicherheitskritischen Aussteller und widerspricht direkt dem Ziel *„so wenig Bibliotheksabhängigkeiten wie möglich“*.
- **Lösung im neuen Plan:** **100 % Pure-Go ohne CGO (`CGO_ENABLED=0`)**:
  - **Zustandsablage (`StateStorePort`):** Für bis zu mehrere Tausend Profile reicht ein **atomarer, dateibasierter Pure-Go-Store** (JSON-Snapshot + Write-Ahead-Log mit `fsync` + `flock`, **0 externe Abhängigkeiten**!). Ein optionaler Pure-Go-SQLite-Adapter kann später hinter demselben Interface nachgerüstet werden.
  - **Kryptografie, HTTP, TLS, X.509, JSON, JWS, ACME:** Vollständig auf Basis der **Go-Standardbibliothek** (`crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/hmac`, `crypto/tls`, `crypto/x509`, `net/http`, `encoding/json`) — ein schlanker eigener RFC-8555/9773-ACME-Client (~600 Zeilen) spart den gesamten `acmez`-Abhängigkeitsbaum und gibt volle Kontrolle über EAB, ARI, `profiles` und künftige PQC-/MTC-Felder!
  - **DNS-Wireformat:** Entweder ein **minimalistischer eigener RFC-1035/RFC-8945-Encoder/Decoder** (nur `SOA`, `NS`, `TXT`, `EDNS0`, `TSIG`) für **0 externe Runtime-Abhängigkeiten**, oder als einzige externe Bibliothek `miekg/dns` (BSD-3-Clause, keine transitiven Abhängigkeiten). Im neuen Plan wird der **Zero-Dependency-Pfad** bevorzugt und exakt spezifiziert.

### Befund #3 (P0 · Lücke) – Lokale Ablaufsperre ab `T` am TLS-Verbraucher technisch nicht spezifiziert
- **Fundstelle:** Ausgangsplan Abschnitt 7 („Was die lokale Sperre tatsächlich bewirkt“).
- **Problem:** Der Plan fordert, dass der TLS-Verbraucher ab `jetzt ≥ T` selbständig die betroffene Bindung sperrt, neue und wiederaufgenommene TLS-Sitzungen abweist — **auch wenn der Agent ausgefallen ist**. Gängige Dienste (nginx, Apache, HAProxy, Postfix, Dovecot) besitzen diese Funktion jedoch nicht.
- **Auswirkung:** Die Anforderung ist ohne zusätzliche Komponente auf Standard-Debian-/Ubuntu-Hosts nicht abnahmefähig.
- **Lösung im neuen Plan:** Zwei klar dokumentierte, tatsächlich realisierbare Betriebsmodelle:
  - **Modell 1 (Standard-Dienste wie nginx/HAProxy):** Ein unabhängiger, extrem kleiner **systemd-Guard-Timer (`secure-acme-guard`)**, getrennt vom Agenten-Prozess, prüft unabhängig das live ausgelieferte Zertifikat und deaktiviert ab `jetzt ≥ T` atomar den vHost-Symlink/Listener-Snippet + Reload.
  - **Modell 2 (Hochsicherheit / harte Selbstsperre):** Ein optionaler, schlanker Pure-Go **SNI-TLS-Terminator/Gate**, der `notAfter` bei jedem Handshake und jedem Session-Ticket-Check nativ prüft und ab `jetzt ≥ T` sofort ablehnt.

### Befund #4 (P0 · Widerspruch) – Doppeltes mTLS 1.3 auf dem lokalen Unix-Socket (Over-Engineering)
- **Fundstelle:** Ausgangsplan Abschnitt 4 Punkt 2.
- **Problem:** Zwischen lokalem Aufrufer (Timer/Dienst) und lokalem Agenten **auf demselben Host** verlangt der Plan über denselben Unix-Socket gleichzeitig `SO_PEERCRED` (Kernel-UID) **und** vollständiges mTLS 1.3 mit Offline-CA und Sperrliste.
- **Auswirkung:** Gegen einen kompromittierten Host-`root` bietet lokales mTLS auf demselben Host **keinen** zusätzlichen Schutz (da `root` den lokalen Client-Key lesen kann — wie der Plan in der Vertrauensgrenzen-Tabelle selbst einräumt). Es verdoppelt aber die PKI-Komplexität und schafft ein klassisches Betriebsrisiko (abgelaufene interne Client-Zertifikate legen die eigentliche Zertifikatserneuerung lahm!).
- **Lösung im neuen Plan:**
  - **Lokal auf dem Host (Unix-Socket `/run/secure-acme-dns/webhook.sock`):** `0660` Dateirechte + Kernel-`SO_PEERCRED` (exakte UID/GID-Prüfung) + optionales HMAC-SHA256-Token pro Dienst (systemd `LoadCredential`). Einfach, robust, ohne lokale PKI-Ablaufgefahr.
  - **Über das Netzwerk (Host-Agent ↔ getrennter Aussteller):** Zwingend **mTLS 1.3 mit hybrider PQC-Gruppe `X25519MLKEM768`** + individueller Host-Identität + Sperrliste + strikter Profil-Positivliste.

### Befund #5 (P1 · Widerspruch) – Starres `T−10d`-Schema blockiert Kurzzeit- & PQC-MTC-Zertifikate
- **Fundstelle:** Ausgangsplan Abschnitt 5 & Abschnitt 7 („Verbindliche Ablaufstufen“).
- **Problem:** Die feste Prüfstufe `T−10d` liegt bei `shortlived` (160 h) und den kommenden PQC-MTCs (`mtcshortlived`, 6 Tage) **vor `notBefore`**. Der Ausgangsplan schließt solche Profile daher pauschal vom Regelbetrieb aus.
- **Auswirkung:** Das widerspricht direkt dem Ziel, auf künftige **PQC-Zertifikate (MTCs ab 2027)** und immer kürzere CA-Laufzeiten vorbereitet zu sein.
- **Lösung im neuen Plan:** **Laufzeitadaptives Zwei-Klassen-Eskalationsmodell** (explizit je Profil konfiguriert):
  - **Klasse Standard (`L ≥ 30 Tage`, z. B. 90/64/45 Tage):** Exakt die bewährten Stufen `T−10d`, `T−5d`, `T−2d`, `T−1d`, `T−18h`, `T−12h`, `T−6h`, `ab T`.
  - **Klasse Kurzzeit / PQC-MTC (`L < 30 Tage`, z. B. 160 h / 6 Tage):** Erneuerung ab `B + L/2` (bzw. ARI), Eskalation bei `T−48h` (Prüfung 1), `T−24h` (Warnung 1), `T−12h` (Warnung 2), `T−6h` / `T−3h` / `T−1h` (Fehler 1–3), `ab T` (Sperre).

### Befund #6 (P1 · Scope-Klärung) – Multi-CA & EAB vs. bewusster Fokus auf Let’s Encrypt
- **Fundstelle:** Ausgangsplan Abschnitt 5.
- **Problem:** Der Ausgangsplan ist auf **Let’s Encrypt** zugeschnitten und enthält kein External Account Binding (EAB) für andere CAs.
- **Entscheidung (15.12.2026):** Projektleitung hat ausdrücklich beschlossen: **Die einzige CA ist Let’s Encrypt** (aktuelles ACME-DNS-01-Protokoll + Pebble im Labor/CI; keine anderen CAs, kein EAB). Künftige CA- oder Protokolländerungen werden erst bei Bedarf in der Zukunft eingebaut. Der neue [Implementierungsplan v2](02-implementierungsplan-v2.md) setzt diesen klaren Fokus über `LetsEncryptPort` ohne unnötigen Multi-CA-Ballast um.

### Befund #7 (P1 · Lücke) – Fehlende konkrete technische Verträge (API, Schemas, Zustandsautomat)
- **Fundstelle:** Ausgangsplan Abschnitte 4, 6 & 7.
- **Problem:** Es fehlen konkrete JSON-Schemas für `POST /v1/renew`, `GET /v1/orders/{id}`, `profiles.json`, das Zustandsmodell und die Projekt-/Modulstruktur. Kein Entwickler kann direkt daraus implementieren, ohne zentrale Datenformate erst zu erfinden.
- **Lösung im neuen Plan:** Vollständige, konkrete API-Verträge, JSON-Beispiele, Fehlercode-Katalog, Zustandsautomat und Go-Paketstruktur im neuen [Implementierungsplan v2](02-implementierungsplan-v2.md).

### Befund #8 (P1 · Ungenauigkeit) – PQC-Lücken bei mTLS-Transport, TSIG & Go-Mindestversion
- **Fundstelle:** Ausgangsplan Abschnitt 5 („PQC“).
- **Problem:**
  1. Für den internen mTLS-Kanal (Host ↔ Aussteller) wird `X25519MLKEM768` nicht ab Tag 1 vorgeschrieben, obwohl es in Go ≥ 1.24 nativ in `crypto/tls` enthalten ist und *Harvest-Now-Decrypt-Later* sofort verhindert.
  2. Die PQC-Sicherheit von **TSIG (HMAC-SHA-256 / ≥ 256 Bit)** als symmetrischem Verfahren (Grover-resistent, ≥ 128 Bit Post-Quantum-Sicherheit) wird nicht erwähnt.
  3. Die konkrete Mindest-Go-Version (z. B. Go 1.25+/1.27) fehlt als verbindliche Build-Vorgabe.
- **Lösung im neuen Plan:** Alle drei Punkte sind im [Implementierungsplan v2](02-implementierungsplan-v2.md) verbindlich festgelegt.

### Befund #9 (P1 · Scope-Overload) – Überladene Abnahmeanforderungen für `0.0.1`
- **Fundstelle:** Ausgangsplan Abschnitte 2, 8, 9 & 10.
- **Problem:** Bereits für die erste Laborversion `0.0.1` verlangt der Plan eine zweite unabhängige Person, getrennte Freigabeschlüssel, zwei autoritative DNS-Server, 1.000 Profile / 100 Hosts und volle Compliance-Register.
- **Auswirkung:** Hohes Risiko der „Analyse-Paralyse“ — bevor überhaupt ein erster funktionierender ACME-DNS- & Webhook-Durchlauf existiert.
- **Lösung im neuen Plan:** Klare **4-Phasen-Roadmap** (`v0.1.0` lauffähiger Kern im Labor mit Pebble → `v0.2.0` Härtung, ARI, Multi-CA & Ablaufstufen → `v0.3.0` PQC-Pilot, `.deb`-Pakete & Audit → `v1.0.0` Produktionsfreigabe).

### Befund #10 (P2 · Formale Ungenauigkeit) – Fehlende Versionierungs- & Änderungsdokumentation
- **Fundstelle:** Repository-Wurzel.
- **Problem:** Keine `VERSION`-Datei, kein `CHANGELOG.md`, kein fortlaufendes Aktivitätsprotokoll, und Verwechslung des KI-Coautors (Grok vs. GPT-6.3 Astra). Zudem liegen 4 unversionierte `.zip`-Sicherungskopien im Arbeitsverzeichnis (dürfen nicht in Git eingecheckt werden).
- **Lösung:** Ab sofort gepflegte [VERSION](../VERSION) (`0.0.3`), [CHANGELOG.md](../CHANGELOG.md) und [docs/03-aktivitaetsprotokoll.md](03-aktivitaetsprotokoll.md).

### Befund #11 (P0 · CRA-Lücke) – Fehlende eingebaute CRA-Selbstauskunft (Sicherheit, Updatestand & 3rd-Party-Bibliotheken)
- **Fundstelle:** Ausgangsplan Abschnitt 9 („CRA“) sowie erste Planfassung `0.0.2` (Phasen 3 & 4).
- **Problem:** Sowohl der Ausgangsplan als auch der erste Entwurf von `0.0.2` behandelten den EU Cyber Resilience Act (**VO (EU) 2024/2847**) lediglich als organisatorische Checkliste bzw. nachgelagerte Build-Artefakte in Phase 3 (`v0.3.0`) und Phase 4 (`v1.0.0`). Die Software selbst lieferte jedoch noch **keine eingebaute, maschinen- und menschenlesbare Selbstauskunft** zu Sicherheitsstatus, aktuellem Versions-/Updatestand, Support-Zeitraum, Drittanbieter-Bibliotheken (CycloneDX-1.6-SBOM / BSI TR-03183-2), Lizenzen (`NOTICE`) und Schwachstellenstatus (OpenVEX 0.2).
- **Lösung im neuen Plan (`0.0.3`):** Eigener **Abschnitt 3.5** in [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md) und Vorziehen von **CRA-by-Design in Phase 1 (`v0.1.0`)**: Jedes Binary bettet über `internal/crainfo` (`go:embed`) seine eigene CycloneDX-1.6-SBOM, OpenVEX-0.2-Status, Lizenzen, Build-/Support-Daten und Sicherheitsinfos ein, abrufbar über `secure-acme-cli cra-info [--json]`, `sbom`, `licenses`, `vex`, `verify-update` (offline via signiertem Release-Manifest, ohne Phone-Home) sowie `GET /v1/cra-status`.

---

## 4. Bewertung der 4 Vorschläge aus `docs/ki-reviewpaket.md`

| Vorschlag im Reviewpaket | Bewertung | Übernahme in Implementierungsplan v2 |
| :--- | :---: | :--- |
| **P0 · Rechtevergleich vor jeder Profiländerung** | ✅ **Sehr sinnvoll** | Übernommen in **Phase 2 (`v0.2.0`)** als Dry-Run-Befehl `secure-acme-dns diff-policy`, der Konflikte (gemeinsames TXT-Ziel, Basisname+Wildcard, zu breite Zone) vor Aktivierung blockiert. |
| **P0 · Unabhängiger Stand für die Wiederherstellung (Anti-Rollback)** | ✅ **Sehr sinnvoll** | Übernommen in **Phase 2 (`v0.2.0`)** via monotoner `policy_epoch`-Zählung und externem Epoch-Anker, damit alte Backups keinen entzogenen Host reaktivieren. |
| **P1 · Erneuerungsreserve je Domain (Kontingent-Prognose)** | ✅ **Sinnvoll** | Übernommen in **Phase 2 (`v0.2.0`)** als Offline-Simulation & Metrik je registrierter Domain (Public Suffix), verhindert Rate-Limit-Staus bei großen Wellen. |
| **P1 · Gemischte Versionsstände proben** | ✅ **Sinnvoll** | Übernommen ab **Phase 3 (`v0.3.0`)** über explizite Protokoll-Versionsaushandlung (`/v1/...`, `protocol_version`) und Kompatibilitätstests Alt↔Neu. |

---

## 5. Beschlossene Start- & Scope-Entscheidungen vor Start der Codierung (`v0.1.0`)

Die folgenden **7 verbindlichen Entscheidungen** wurden am **13.12.2026 und 15.12.2026 beschlossen** und in [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md) (Abschnitt 0) verankert:

1. ✅ **Programmiersprache:** **Go (≥ 1.25, `CGO_ENABLED=0`, genau 1 externe Abhängigkeit `golang.org/x/sys`)** — statische Single-Binaries für Debian/Ubuntu.
2. ✅ **DNS-Betriebsmodus (`acme-dns`-Protokoll):** **Modus A (eingebauter minimaler autoritativer ACME-DNS-Responder auf UDP/TCP 53)** in `v0.1.0`; optional **Modus B (RFC 2136 + TSIG ≥ 256 Bit)** in `v0.2.0` hinter demselben `DnsBackendPort`.
3. ✅ **CA-Fokus: Ausschließlich Let’s Encrypt:** Nur das **aktuell produktive Let’s-Encrypt-ACME-DNS-01-Protokoll** (Staging/Produktion + Pebble im Labor/CI). **Keine anderen CAs**, kein EAB.
4. ✅ **Keine spekulative Zukunftsimplementierung:** Saubere Ports halten den Code erweiterbar; künftige Protokoll-/PQC-Zertifikatsänderungen werden erst dann eingebaut, wenn Let’s Encrypt sie produktiv einführt. Internes mTLS nutzt heute bereits nativ Go-TLS-1.3 + `X25519MLKEM768`.
5. ✅ **Striktes JSON mit exaktem Vertrag & Format:** Formale JSON-Schemas (Draft 2020-12 in `schemas/`) + Zero-Tolerance-Parser (`internal/jsonstrict`: Größen-/Tiefenlimits, `DisallowUnknownFields`, Duplicate-Key-Ablehnung, EOF-Check, exakte Feldformate, Fuzzing).
6. ✅ **Host-Root, Ziel-Verbraucher & Sperre:** Regulärer Schlüsselwechsel am Host erlaubt (`require_key_approval: true` optional); erster Ziel-Verbraucher **`nginx` auf Debian 13 / Ubuntu 24.04 LTS** inkl. unabhängigem `secure-acme-guard`-Timer ab `T`.
7. ✅ **Vollständige CRA-Umsetzung (EU 2024/2847):** Vollständige Implementierung aller geforderten **CRA-Schnittstellen** (CLI + HTTP), **CRA-Dokumente** (`SECURITY.md`, `NOTICE`, CycloneDX-1.6-SBOM, OpenVEX 0.2, Anhang II, Anhang VII, Anhang V) und **CRA-Siegel / kryptografischen Nachweise** (signiertes Release-Manifest, `SHA256SUMS.txt`, SLSA-Provenance, `verify-seal`, CE-Siegel-Vorbereitung).

---

**Weiterführend:** Der konkrete, umsetzungsreife Bauplan steht in **[docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md)**.
