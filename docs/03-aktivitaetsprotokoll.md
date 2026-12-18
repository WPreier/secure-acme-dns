<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Aktivitäts- & Entscheidungsprotokoll (`secure-acme-dns`)

> **Autoren / Pflege:** Wolfgang Preier (Entwickler / Projektleitung) & **Antigravity** (AI Co-Author, kein Maintainer)

Dieses Protokoll dokumentiert transparent und chronologisch alle Prüfungen, Entscheidungen, Dokumentations- und Code-Änderungen im Repository `WPreier/secure-acme-dns`.

---

## `2026-12-19` – Dokumentationspatch `0.0.9`: Gegenlese zum Produktivkonzept

- **Auftrag:** Die von Wolfgang Preier angenommene Gegenlese auf Basis von
  [Dokumentation `0.0.8`](https://github.com/WPreier/secure-acme-dns/commit/e3f404debb5729161a9524afc721b455f0b743ba)
  in [Produktivkonzept](produktiv-acme-dns.plan.md) und
  [Prüfbriefing](pruefbriefing-produktiv.md) eingearbeitet.
- **Pilotvorgaben:** Guard mit Live-SNI-Generationsvergleich, Graceful Drain,
  externer Überwachung und ausgewiesenem Restrisiko. Unsignierte Zone ohne
  DS, signierter Snapshot-Push per mTLS an NS1 und NS2, kein Bestätigen bei
  abweichenden Serials. Profilblockade und quittierte Entsperrung, begrenzte
  Bereinigung nach Rechteentzug und Aktivierung unabhängig von `cleanup_pending`.
  Fristen auf ganze Sekunden abrunden; feste Leiter nur für `classic` ab 30 Tagen.
- **Vorabaufgabe:** NISG-Einstufung sofort klären; bei ursprünglicher
  Registrierungspflicht spätestens am **4. Jänner 2027** registrieren.
  Abweichend von v3 sind CRA-Vollnachweis, CE und `ppc-sealservice` nur
  bei belegter Herstellerrolle ein Gate für `v1.0.0`. Betriebslogs und
  zugriffsgeschütztes Zuordnungsregister trennen.
- **Grenzen:** Rechtsträger und konkrete Testdomain bleiben offen.
  Nur [`VERSION`](../VERSION) auf `0.0.9` erhöht, [Changelog](../CHANGELOG.md)
  und Versionshinweise nachgeführt. [`LAB_VERSION`](../LAB_VERSION) bleibt
  `0.0.2`. Kein Software-Tag, kein Server- oder CA-Zugriff, keine Freigabe.

---

## `2026-12-18` – Dokumentationspatch `0.0.8`: Produktivkonzept und Prüfbriefing

- **Auftrag:** Wolfgang Preier hat die Aufnahme des
  [Produktivkonzepts](produktiv-acme-dns.plan.md) und des
  [eigenständigen Prüfbriefings](pruefbriefing-produktiv.md) in die
  Dokumentation beauftragt. Die unabhängige Gegenprüfung steht aus.
- **Bezugsstand:** [Commit `8a3c136a2766d86843b0ddf3d32814c99986f149`](https://github.com/WPreier/secure-acme-dns/commit/8a3c136a2766d86843b0ddf3d32814c99986f149).
  Der mitgeteilte Serverbefund betrifft ausschließlich das isolierte Labor
  mit Pebble. Er ist kein Nachweis für öffentlichen DNS- oder CA-Betrieb.
- **Versionen:** Nur [`VERSION`](../VERSION) von `0.0.7` auf `0.0.8`
  erhöht. [`LAB_VERSION`](../LAB_VERSION) bleibt `0.0.2`. Wegweiser,
  Laboranleitungen und [Changelog](../CHANGELOG.md) trennen die beiden Stände.
- **Grenze:** Keine Änderung an Laborsoftware, Server oder DNS. Kein neuer
  Software-Tag. Externes Staging und Produktivpilot erfordern jeweils eine
  eigene Freigabe.

---

## `2026-12-17` – Laborsoftware `0.0.2` und Installation auf Debian 13 vorbereitet

- **Umfang:** [Installationsanleitung für Debian 13](07-installation-debian-13.md)
  mit getrenntem Dienstkonto, lokaler Test-CA, isoliertem systemd-Beispiel,
  Profilwechsel, Abnahme und Rückbau. Keine Änderung am Ausstellungsablauf.
- **Versionen:** [`LAB_VERSION`](../LAB_VERSION) von `0.0.1` auf `0.0.2`
  erhöht, CRA-Schema, SBOM, VEX und Tests angepasst. [`VERSION`](../VERSION)
  bleibt `0.0.7`. Der vorhandene Git-Tag `v0.0.2` bezeichnet Planungsunterlagen.
- **Lokal geprüft:** `make check`, Race- und Fuzztests, außerdem Ausstellung,
  Erneuerung, DNS-Bereinigung und Rückfall mit nginx, Apache und SeDat im
  netzisolierten Debian-13.8-Userspace. Shell-Beispiele zur Bedienung am
  lokalen Labor erprobt und die Unit mit `systemd-analyze verify` geprüft.
- **Grenze:** Kein separat gebootetes Debian-System, keine Installation auf
  einem Zielrechner, kein Release und keine Verbindung zu einer öffentlichen CA.

---

## `2026-12-16` – Erste Laborsoftware `0.0.1` (unveröffentlicht)

- **Auftrag:** Wolfgang Preier hat die Codeerstellung für das erste prüfbare
  Labor freigegeben. Die Softwareversion liegt in [`LAB_VERSION`](../LAB_VERSION).
  Der Planstand `0.0.7` und die Meilensteinbezeichnung `v0.1.0` in
  [Plan v3, Abschnitt 5](05-implementierungsplan-v3.md) bleiben bestehen.
- **Entscheidung:** Wegwerflabor mit einem festen Profil je Lauf, eigener
  Test-CA (Pebble), eigenem DNS-Prozess, Unix-Socket, getrenntem Agenten und
  Aussteller. Unprivilegierte Prozesse unter derselben Labor-UID, kein
  Eingriff in Systemdienste. Kein Wiederanlauf aus einem alten CA-Backup.
- **Nachweise:** Auf Ubuntu 24.04.5 und in einem vom Netz getrennten
  Debian-13.8-Userspace mit gemeinsamem Kernel wurden reale Erstausstellung,
  Erneuerung, DNS-Bereinigung, TLS-Auslieferung, Rückfall und Wiederanlauf
  nach unterbrochenem Wechsel für nginx, Apache und SeDat geprüft.
- **Grenzen:** [Anleitung, Tests und offene Nachweise](06-labor-0.0.1.md).
  Kein Tag, Paket, Rollout, Produktionszugriff oder Konformitätsnachweis.

---

## `2026-12-16` – Version `0.0.7`: Ergänzung von `apache`- und `sedat`-Profil für `v0.1.0 – Labor`

- **Auslöser:** Auftrag von Wolfgang Preier, im Meilenstein `v0.1.0 – Labor` neben `nginx` ein **`apache`-Profil** und ein **`sedat`-Profil** (anhand des [WPreier/sedat](https://github.com/WPreier/sedat)-Repositories) zu ergänzen.
- **Prüfergebnis (`sedat` Stand `0.3.1` & `sedat-zertifikat`):** SeDat verwendet eine **Linux-Landlock-Sandbox**, die den Lesezugriff an den **exakten Inode** der Zertifikatsdateien `/etc/sedat/tls/fullchain.pem` und `/etc/sedat/tls/privkey.pem` (`root:sedat`, `0640`) bindet. Zertifikats-Updates müssen daher **inode-erhaltend** in die bestehende Datei geschrieben werden (kein `rename`), gefolgt von `sedat --config /etc/sedat/sedat.toml --validate`, Live-Reload über den Admin-Unix-Socket (`reload`, ggf. `AUTH <token>`) oder `SIGHUP` (`systemctl reload sedat`) sowie Live-SNI- & `ready`-Prüfung.
- **Durchgeführte Änderungen:**
  1. **[docs/05-implementierungsplan-v3.md](05-implementierungsplan-v3.md) & [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md):** Verbraucherprofile `nginx`, `apache` (`apache2`) und `sedat` (`consumer_type`) inkl. ihrer spezifischen Validierungs-, Aktivierungs-, Reload- und Rückfallmechanismen verbindlich in `v0.1.0 – Labor` aufgenommen.
  2. **Versionierung & Navigation:** [VERSION](../VERSION) auf **`0.0.7`** erhöht, [CHANGELOG.md](../CHANGELOG.md) und [README.md](../README.md) aktualisiert.
  3. **Git-Workflow:** Änderungen auf Branch `docs/add-apache-sedat-profiles-v0.0.7` gesichert, in `main` gemerged, als **`v0.0.7`** getaggt, auf GitHub gepusht und über Google Drive (`Meine Ablage\secure-acme-dns`) synchronisiert.

---

## `2026-12-16` – Version `0.0.6`: Schnittstelle zu `ppc-sealservice` (`seals.ppc.at`) für CRA-Dokumentensiegel

- **Auslöser:** Auftrag von Wolfgang Preier zur Prüfung des unabhängigen Repositories [WPreier/ppc-sealservice](https://github.com/WPreier/ppc-sealservice) und Einplanung einer Schnittstelle für die versiegelten CRA-Dokumente.
- **Prüfergebnis (`ppc-sealservice` Stand `0.2.0`):** Öffentlicher Transparenz-Log- & Siegeldienst (`https://seals.ppc.at/`, Apache-2.0) mit API v1: HMAC-SHA256-Authentifizierung über 4 Header (`PPC-Client`, `PPC-Zeit`, `PPC-Nonce`, `PPC-Signatur`), reine Hash-Einreichung (`POST /v1/hashes`, 1–1000 SHA-256-Hashes, idempotent), Nachweis-Abruf (`GET /v1/nachweis/{hash}`, Format `ppc-nachweis/1` mit RFC-9162-Merkle-Einschlussbeweis und C2SP-`signed-note`-Checkpoint Ed25519 + ML-DSA-65, künftig inkl. eIDAS-Zeitstempel/WORM/Anker) sowie öffentliche Prüfschlüssel unter `GET /schluessel/`.
- **Durchgeführte Planungsänderungen:**
  1. **[docs/05-implementierungsplan-v3.md](05-implementierungsplan-v3.md) & [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md):**
     - `SealServicePort` + Pure-Go-Adapter `internal/sealclient` (0 neue Abhängigkeiten), Schema `schemas/ppc-nachweis.schema.json`, Ablage `seals/`, CLI-Befehle `seal-submit` & offline `verify-seal` (RFC-9162-Merkle- & Ed25519-Checkpoint-Prüfung ohne Netzwerkzugriff) sowie `GET /v1/cra-seals` ergänzt.
     - **Zirkelabhängigkeits-Schutz verankert:** Da `secure-acme-dns` selbst Zertifikate für `seals.ppc.at` ausstellen kann, ist die CRA-Versiegelung strikt von der ACME-DNS-01-Zertifikatserneuerung entkoppelt.
  2. **Versionierung & Navigation:** [VERSION](../VERSION) auf **`0.0.6`** erhöht, [CHANGELOG.md](../CHANGELOG.md) und [README.md](../README.md) aktualisiert.
  3. **Git-Workflow:** Änderungen auf Branch `docs/ppc-sealservice-integration-v0.0.6` gesichert, in `main` gemerged, als **`v0.0.6`** getaggt, auf GitHub gepusht und über Google Drive (`Meine Ablage\secure-acme-dns`) synchronisiert.

---

## `2026-12-15` – Version `0.0.5`: Fokus Let’s Encrypt DNS-01, vollständige CRA-Schnittstellen/-Dokumente/-Siegel & strikte JSON-Absicherung

- **Auslöser:** Präzisierung der Projektvorgaben durch Wolfgang Preier: Fokus auf `acme-dns`-Protokoll-DNS-Server + gesicherten Update-Webhook für das aktuell genutzte **Let’s Encrypt ACME-DNS-01**-Protokoll (keine anderen CAs; künftige Änderungen erst in der Zukunft), vollständige Umsetzung aller geforderten **CRA-Schnittstellen, -Dokumente und -Siegel**, sowie strikte **JSON-Absicherung** mit exaktem Vertrag und Format.
- **Durchgeführte Änderungen:**
  1. **[docs/05-implementierungsplan-v3.md](05-implementierungsplan-v3.md) & [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md):**
     - Scope auf **ausschließlich Let’s Encrypt** (`LetsEncryptPort`, Staging/Produktion + Pebble im Labor/CI) geschärft; Multi-CA, EAB und vorgezogene spekulative PQC-Zertifikats-/MTC-Piloten aus der aktuellen Roadmap entfernt.
     - **Strikte JSON-Absicherung** mit 6 formalen JSON-Schemas (`schemas/`, Draft 2020-12) und Zero-Tolerance-Parser `internal/jsonstrict` (Duplicate-Key-Ablehnung, `DisallowUnknownFields`, EOF-Check, Größen-/Tiefenlimits, exakte Feldformate, Fuzzing) verankert.
     - **Vollständige CRA-Umsetzung (EU 2024/2847)** abgedeckt: alle CLI-/HTTP-Schnittstellen (`cra-info`, `sbom`, `licenses`, `vex`, `verify-update`, `verify-seal`, `/v1/cra-status`, `/v1/cra-sbom`, `/v1/cra-vex`), alle CRA-Pflichtdokumente (`SECURITY.md`, `NOTICE`, SBOM, OpenVEX, Anhang II, Anhang VII, Anhang V EU-Konformitätserklärung) sowie CRA-Siegel & kryptografische Nachweise (`release-manifest.json` + Signatur, `SHA256SUMS.txt`, SLSA-Provenance, `conformity_seal` / CE-Vorbereitung).
  2. **[docs/01-review-bericht-planbewertung.md](01-review-bericht-planbewertung.md):** Befund #6 und Abschnitt 5 an die 7 verbindlichen Entscheidungen vom 13.–15.12.2026 angepasst.
  3. **Versionierung & Navigation:** [VERSION](../VERSION) auf **`0.0.5`** erhöht, [CHANGELOG.md](../CHANGELOG.md) und [README.md](../README.md) aktualisiert; `0.0.4`-Zweitprüfung ([docs/04-zweitpruefung-plan.md](04-zweitpruefung-plan.md)) und Plan v3 sauber mit eingecheckt.
  4. **Git-Workflow:** Änderungen auf Branch `docs/plan-le-only-cra-strict-json-v0.0.5` gesichert, sauber in `main` gemerged, als **`v0.0.5`** getaggt und auf GitHub (`WPreier/secure-acme-dns`) gepusht.

---

## `2026-12-14` – Version `0.0.4`: Zweitprüfung und Implementierungsplan v3

- Ausgangsplan, KI-Reviewpaket, ersten Review und Plan v2 auf `main` bei `a976fe58a92abccd1542d1ecadb01ac70a1c3e94` gegengeprüft.
- Protokoll- und Rechtsangaben anhand der in den Dokumenten verlinkten RFCs, der CA-Dokumentation, des CRA und der EU-Durchführungsverordnung überprüft.
- [Zweitprüfung](04-zweitpruefung-plan.md) und [Implementierungsplan v3](05-implementierungsplan-v3.md) ergänzt. Die empfohlenen Abweichungen zur DNS-Prozessgrenze, zur Bibliotheksobergrenze und zur harten Ablaufsperre sind vor Implementierung zu bestätigen.
- [README](../README.md), [CHANGELOG](../CHANGELOG.md) und [VERSION](../VERSION) angepasst. Dieser Stand enthält Planungsdokumentation. Labor- und Produktionsnachweise stehen in der Roadmap.
- Zur Nachvollziehbarkeit dient der GitHub-Pull-Request für die Zusammenführung. Für die Drive-Ablage ist eine versionierte Kopie des über GitHub verifizierten Dokumentationsstands vorgesehen.

---

## `2026-12-14` – Version `0.0.3` (Ergänzung): Einheitliche Co-Author-Ausweisung

- **Auslöser:** Wunsch von Wolfgang Preier, **Antigravity (AI Co-Author)** in allen relevanten Dokumenten sichtbar und einheitlich als Co-Author einzutragen und auf GitHub (`main`) sowie Google Drive zu sichern.
- **Durchgeführte Änderungen:** Sichtbare Co-Author-Vermerke bzw. SPDX-Copyright-Header einheitlich in [README.md](../README.md), [CHANGELOG.md](../CHANGELOG.md), [docs/01-review-bericht-planbewertung.md](01-review-bericht-planbewertung.md), [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md) und [docs/03-aktivitaetsprotokoll.md](03-aktivitaetsprotokoll.md) ergänzt (Baseline-Dateien `0.0.1` blieben unverändert).

---

## `2026-12-13` – Version `0.0.3`: Bestätigte Startentscheidungen & Eingebaute CRA-Selbstauskunft (EU 2024/2847)

- **Auslöser:** Freigabe der 5 Startentscheidungen durch Wolfgang Preier sowie explizite Nachprüfung, ob die Software im Plan bereits für den EU Cyber Resilience Act (CRA) vorbereitet alle vorgeschriebenen Informationen zu Sicherheit, Updatestand und Drittanbieter-Bibliotheken liefert.
- **Ergebnis der CRA-Nachprüfung:** In `0.0.2` waren CycloneDX-SBOM, `SHA256SUMS.txt` und `SECURITY.md` erst in Phase 3 (`v0.3.0`) bzw. Phase 4 (`v1.0.0`) skizziert, ohne eingebaute Laufzeit-/CLI-Selbstauskunft und ohne Offline-Update-Verifikation oder OpenVEX. Diese Lücke wurde als **Befund #11 (P0 · CRA-Lücke)** dokumentiert und vollständig behoben.
- **Durchgeführte Änderungen:**
  1. **[docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md):**
     - Abschnitt 0 mit den **5 verbindlich beschlossenen Startentscheidungen** ergänzt.
     - Neuen **Abschnitt 3.5 („Eingebaute CRA-Konformitäts- & Sicherheitsauskunft“)** aufgenommen: Paket `internal/crainfo` mit per `go:embed` eingebetteter CycloneDX-1.6-SBOM (BSI TR-03183-2), OpenVEX-0.2-Status, Lizenzen/`NOTICE`, Build-/Support-Zeitraum, Offline-Update-Verifikation (`verify-update` ohne Phone-Home), CLI-Befehlen (`cra-info [--json]`, `sbom`, `licenses`, `vex`, `verify-update`), Endpunkt `GET /v1/cra-status` (mit konkretem JSON-Schema & Positivlisten-Schutz) sowie CRA-Anhang-II-Dokumentation (`docs/cra-sicherheitshinweise.md`) und Hinweis auf CRA Anhang III Klasse I Nr. 9.
     - Repository-Struktur (Abschnitt 4) und alle 4 Umsetzungsphasen (Abschnitt 5) aktualisiert — **CRA-by-Design, `SECURITY.md`, SBOM, VEX und Basis-CI starten bereits in Phase 1 (`v0.1.0`)**.
  2. **[docs/01-review-bericht-planbewertung.md](01-review-bericht-planbewertung.md):** Befund #11 (P0 · CRA-Lücke) ergänzt und die 5 Startentscheidungen als verbindlich beschlossen markiert.
  3. **Konsistenzprüfung & Versionierung:** Alle Dokumente auf Widerspruchsfreiheit, gültige relative Links und `Apache-2.0`-SPDX-Header geprüft; [VERSION](../VERSION) auf **`0.0.3`** erhöht, [CHANGELOG.md](../CHANGELOG.md) und [README.md](../README.md) aktualisiert.
  4. **Git-Workflow:** Änderungen auf Branch `docs/cra-readiness-and-plan-v0.0.3` gesichert, sauber in `main` gemerged, als **`v0.0.3`** getaggt und auf GitHub (`WPreier/secure-acme-dns`) gepusht.

---

## `2026-12-13` – Version `0.0.2`: Plan-Review, Implementierungsplan v2 & Repo-Strukturierung

- **Auslöser:** Auftrag von Wolfgang Preier zur kritischen Prüfung des bestehenden Plans auf Vollständigkeit, Konsistenz, Lücken, Widersprüche und Ungenauigkeiten sowie zur Erstellung eines konsolidierten Implementierungsplans mit Fokus auf funktionierendes ACME-DNS, funktionierenden internen Webhook, maximale Sicherheit (PQC & CA-Zukunft), minimale Bibliotheksabhängigkeiten und ausführliche menschenlesbare Dokumentation.
- **Durchgeführte Schritte:**
  1. **Bestandsaufnahme:** Repository `WPreier/secure-acme-dns` lokal (`C:\Users\Preier.PPC\Meine Ablage\secure-acme-dns`) und auf GitHub (`main` @ `e445b5c`) geprüft. Dateien [README.md](../README.md), [docs/ki-reviewpaket.md](ki-reviewpaket.md), [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md) vollständig gelesen. Hinweis: Im lokalen Verzeichnis vorhandene `.zip`-Sicherungen blieben bewusst unversioniert.
  2. **Kritische Planbewertung erstellt:** [docs/01-review-bericht-planbewertung.md](01-review-bericht-planbewertung.md) mit 10 konkreten Befunden (u. a. Widerspruch „kein eigener DNS-Server“, CGO/`mattn/go-sqlite3`-Bloat, fehlende technische Spezifikation der TLS-Verbraucher-Sperre ab `T`, lokales mTLS-Over-Engineering am Unix-Socket, Konflikt `T−10d` vs. 6-Tage-PQC-MTCs, fehlendes Multi-CA/EAB, fehlende API-/Schema-Verträge) sowie Bewertung der 4 Vorschläge aus dem KI-Reviewpaket.
  3. **Implementierungsplan v2 erstellt:** [docs/02-implementierungsplan-v2.md](02-implementierungsplan-v2.md) mit hexagonaler Port-/Adapter-Architektur (`DnsBackendPort` Modus A eingebauter minimaler autoritativer ACME-DNS-Responder + Modus B RFC 2136/TSIG, `CaProviderPort` inkl. ARI & EAB, `StateStorePort` Pure-Go WAL ohne CGO, `SignerPort` PQC-ready), Zero-CGO-Strategie (1 externe Abhängigkeit `golang.org/x/sys`), konkreten JSON-Verträgen, laufzeitadaptivem Eskalationsmodell und 4-Phasen-Roadmap (`v0.1.0` → `v1.0.0`).
  4. **Versionierung & Navigation ergänzt:** [VERSION](../VERSION) auf **`0.0.2`** angelegt (Patch +1 gegenüber `0.0.1`), [CHANGELOG.md](../CHANGELOG.md) erstellt und [README.md](../README.md) mit einer klaren Link-Übersicht auf alle Dokumente aktualisiert.
  5. **Git-Workflow:** Änderungen auf Branch `docs/review-und-implementierungsplan-v0.0.2` gesichert, sauber in `main` gemerged, als **`v0.0.2`** getaggt und auf GitHub (`WPreier/secure-acme-dns`) gepusht.

---

## `2026-12-13` – Version `0.0.1`: Ausgangsplan & KI-Reviewpaket (Baseline)

- **Stand:** Commit `e445b5c` (Merge von PR #1 `cursor/plan-review-backup-2ed1`).
- **Inhalt:** Initialer Entwurf [docs/secure-acme-dns.plan.md](secure-acme-dns.plan.md), [docs/ki-reviewpaket.md](ki-reviewpaket.md) und `Apache-2.0` [LICENSE](../LICENSE) (Wolfgang Preier & GPT-6.3 Astra).
