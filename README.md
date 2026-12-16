# secure-acme-dns

<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
-->

> **Version:** [`0.0.7`](VERSION) (Planung finalisiert: Let’s Encrypt DNS-01, striktes JSON, CRA-Paket inkl. `ppc-sealservice` & Labor-Profile `nginx`/`apache`/`sedat` – bereit für Phase 1 `v0.1.0`) · **Lizenz:** [Apache License 2.0](LICENSE)

Provide a secure and safe **`acme-dns` protocol DNS server** with a **secured update webhook** (strict JSON contract) for the currently active **Let’s Encrypt ACME DNS-01** protocol, including full **EU Cyber Resilience Act (CRA)** interfaces, documents, and cryptographic seals — with minimal dependencies and thorough human-readable documentation.

---

## Dokumentation & Wegweiser (Alle Dokumente auf einen Blick)

Noch keine Software-Implementierung; alle Planungs-, Review- und Entscheidungsdokumente sind hier zentral verlinkt:

| Dokument | Zweck & Inhalt |
| :--- | :--- |
| **[05 – Implementierungsplan v3 (verbindliche Arbeitsgrundlage `0.0.7`)](docs/05-implementierungsplan-v3.md)** | Aktuelle verbindliche Arbeitsgrundlage für die Umsetzung: `acme-dns`-Protokoll-DNS-Server + gesicherter Update-Webhook, **ausschließlich Let’s Encrypt (aktuelles ACME DNS-01)**, **strikte JSON-Absicherung (`schemas/` + `internal/jsonstrict`)**, **vollständige CRA-Schnittstellen, -Dokumente & -Siegel inkl. [`ppc-sealservice`](https://github.com/WPreier/ppc-sealservice) (`seals.ppc.at`)**, **Labor-Profile für `nginx`, `apache` & [`sedat`](https://github.com/WPreier/sedat)**, Abnahmekriterien & Meilensteine (`v0.1.0` → `v1.0.0`). |
| **[04 – Zweitprüfung des Plans](docs/04-zweitpruefung-plan.md)** | Befunde zu DNS, Webhook, Wiederanlauf, PQC, Bibliotheken und CRA mit Primärquellen (`0.0.4`). |
| **[02 – Implementierungsplan v2 (Detail-Referenz für Schemas & Repo-Struktur)](docs/02-implementierungsplan-v2.md)** | Ergänzende Detail-Referenz (Architekturdiagramm, JSON-Beispiele, `ppc-sealservice`-API-v1-Integration, Verbraucherprofile `nginx`/`apache`/`sedat`, vollständige Repository-Struktur & 4-Phasen-Detailplan, auf Stand `0.0.7` harmonisiert). |
| **[01 – Review-Bericht & Planbewertung](docs/01-review-bericht-planbewertung.md)** | Kritische Prüfung des Ausgangsplans (11 Befunde inkl. CRA-Nachprüfung + 7 beschlossene Start- & Scope-Entscheidungen). |
| **[03 – Aktivitäts- & Entscheidungsprotokoll](docs/03-aktivitaetsprotokoll.md)** | Chronologisches Arbeits- und Änderungsprotokoll aller durchgeführten Prüfungen, Entscheidungen und Releases. |
| **[Ausgangsplan (Baseline `0.0.1`)](docs/secure-acme-dns.plan.md)** | Ursprünglicher Detailplan (Governance, CA-Laufzeiten, rechtliche Prüfpunkte DSGVO/NISG 2026/CRA, Abnahmematrix). |
| **[KI-Reviewpaket (Baseline `0.0.1`)](docs/ki-reviewpaket.md)** | Kurzüberblick, offene Diskussionspunkte und ursprünglicher Prüfauftrag zum Ausgangsplan. |
| **[Changelog](CHANGELOG.md)** & **[VERSION](VERSION)** | SemVer-Versionshistorie (aktuell `0.0.7`). |

---

## Autoren & Rollen

- **Entwickler / Projektleitung:** Wolfgang Preier
- **KI-Coautoren (keine Maintainer; alle Entscheidungen & Freigaben liegen bei Menschen):**
  - Ausgangsplan (`0.0.1`): GPT-6.3 Astra
  - Review-Bericht, Implementierungsplan v2, CRA-Vollausbau, JSON-Vertragssicherheit, `ppc-sealservice`-Integration & Verbraucherprofile (`0.0.2`–`0.0.3`, `0.0.5`–`0.0.7`): **Antigravity** (AI Co-Author, Google DeepMind AI Assistant)
  - Zweitprüfung und Implementierungsplan v3-Basis (`0.0.4`): **OpenAI Codex** (KI-Beitrag zur Dokumentation)

## Lizenz

Für die eigenen Projektinhalte einschließlich Dokumentation gilt die [Apache License, Version 2.0](LICENSE) (SPDX: `Apache-2.0`). Fremdkomponenten behalten ihre jeweiligen Lizenzen.
