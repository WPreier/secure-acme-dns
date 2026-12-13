# secure-acme-dns

<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
-->

> **Version:** [`0.0.3`](VERSION) (Planung, Startentscheidungen & CRA-Konzept abgeschlossen – bereit für Phase 1 `v0.1.0`) · **Lizenz:** [Apache License 2.0](LICENSE)

Provide a secure and safe way to deliver the **ACME DNS-01** protocol with an **internal secure local webhook** for automatic, crypto-agile and PQC-ready certificate lifecycle management — with minimal dependencies and thorough human-readable documentation.

---

## Dokumentation & Wegweiser (Alle Dokumente auf einen Blick)

Noch keine Software-Implementierung; alle Planungs-, Review- und Entscheidungsdokumente sind hier zentral verlinkt:

| Dokument | Zweck & Inhalt |
| :--- | :--- |
| **[01 – Review-Bericht & Planbewertung](docs/01-review-bericht-planbewertung.md)** | Kritische Prüfung des Ausgangsplans auf Vollständigkeit, Konsistenz, Widersprüche, Lücken und Ungenauigkeiten (11 Befunde inkl. CRA-Nachprüfung + Bewertung der 4 Vorschläge + 5 beschlossene Startentscheidungen). |
| **[02 – Implementierungsplan v2 (verbindliche Arbeitsgrundlage)](docs/02-implementierungsplan-v2.md)** | Konsolidierte Zielarchitektur mit den 5 beschlossenen Startentscheidungen (eingebauter minimaler ACME-DNS-Responder + RFC-2136-Adapter, lokaler Unix-Socket-Webhook, Zero-CGO / 1 Abhängigkeit, PQC & Multi-CA/EAB, **eingebaute CRA-Selbstauskunft zu Sicherheit, Updatestand & 3rd-Party-Bibliotheken ab Phase 1**, konkrete API-/Profil-Schemas & 4-Phasen-Roadmap `v0.1.0` → `v1.0.0`). |
| **[03 – Aktivitäts- & Entscheidungsprotokoll](docs/03-aktivitaetsprotokoll.md)** | Chronologisches Arbeits- und Änderungsprotokoll aller durchgeführten Prüfungen, Entscheidungen und Releases. |
| **[Ausgangsplan (Baseline `0.0.1`)](docs/secure-acme-dns.plan.md)** | Ursprünglicher Detailplan (Governance, CA-Laufzeiten, rechtliche Prüfpunkte DSGVO/NISG 2026/CRA, Abnahmematrix). |
| **[KI-Reviewpaket (Baseline `0.0.1`)](docs/ki-reviewpaket.md)** | Kurzüberblick, offene Diskussionspunkte und ursprünglicher Prüfauftrag zum Ausgangsplan. |
| **[Changelog](CHANGELOG.md)** & **[VERSION](VERSION)** | SemVer-Versionshistorie (aktuell `0.0.3`). |

---

## Autoren & Rollen

- **Entwickler / Projektleitung:** Wolfgang Preier
- **KI-Coautoren (keine Maintainer; alle Entscheidungen & Freigaben liegen bei Menschen):**
  - Ausgangsplan (`0.0.1`): GPT-6.3 Astra
  - Review-Bericht, Implementierungsplan v2, CRA-Konzept & Dokumentation (`0.0.2`–`0.0.3`): **Antigravity** (AI Co-Author, Google DeepMind AI Assistant)

## Lizenz

Für die eigenen Projektinhalte einschließlich Dokumentation gilt die [Apache License, Version 2.0](LICENSE) (SPDX: `Apache-2.0`). Fremdkomponenten behalten ihre jeweiligen Lizenzen.
