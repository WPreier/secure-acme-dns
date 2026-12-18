# secure-acme-dns

<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
-->

> **Laborsoftware:** [`0.0.2`](LAB_VERSION) · **Dokumentation:** [`0.0.8`](VERSION) · **Lizenz:** [Apache-2.0](LICENSE)

Ein lokaler Dienst kann für genau ein freigegebenes Testprofil ein Zertifikat
anfordern und erneuern. Der Agent erzeugt den Schlüssel auf dem Host. Ein
getrennter Aussteller erledigt ACME DNS-01 mit einem eigenen DNS-Responder.
Erst nach einem frischen TLS-Handshake mit **nginx, Apache oder SeDat** gilt
das neue Zertifikat als aktiviert.

**Nur für isolierte Labore.** Das Programm nutzt ausschließlich lokales
Pebble und synthetische Namen unter `.test`. Kein Zugriff auf öffentliche
CAs, keine Änderung installierter Dienste, kein Release. Der Laborstand ist
keine Produktionsfreigabe und keine CRA-Konformitätserklärung.

## Einstieg

**Debian 13 (Trixie):** [Komplettes Labor einrichten und prüfen](docs/07-installation-debian-13.md).
Der Git-Tag `v0.0.2` gehört zur früheren Planung. Für die Laborsoftware den
geprüften Commit und `LAB_VERSION` verwenden.

Mit Linux, Go 1.27.5 und Make im Projektverzeichnis:

```sh
make build
bin/secure-acme-cli version
bin/secure-acme-cli cra-info
CGO_ENABLED=0 go test ./...
```

Für den ersten vollständigen Durchlauf: [Laboranleitung und Abnahmetest](docs/06-labor-0.0.1.md).
Sie erklärt die externen Testwerkzeuge, `make integration`, den manuellen
Auftrag über den Unix-Socket und das Verhalten bei Fehlern. Weitere Hinweise:
[Sicherheit](SECURITY.md) · [Verträge](schemas/) · [SBOM und VEX](sbom/) · [Fremdlizenzen](NOTICE).

---

## Dokumentation & Wegweiser (Alle Dokumente auf einen Blick)

Die Laboranleitung beschreibt den heutigen Funktionsumfang. Die Pläne enthalten
auch spätere Ausbaustufen; deren Meilensteinbezeichnungen sind keine Software-Releases.

| Dokument | Zweck & Inhalt |
| :--- | :--- |
| **[Produktivkonzept](docs/produktiv-acme-dns.plan.md)** | Entscheidungsvorlage für `acme-dns.wmd.at`: Trennung vom Pebble-Labor, autoritativer DNS-01-Dienst, Erneuerung, Ablaufsperre, Nachweise und offene Entscheidungen. Keine Betriebsfreigabe. |
| **[Prüfbriefing zum Produktivkonzept](docs/pruefbriefing-produktiv.md)** | Eigenständiger Auftrag für eine unabhängige Zweitmeinung mit Annahmen, Prüffragen und Fundstellen am geprüften Labor-Commit. |
| **[07 – Installation auf Debian 13](docs/07-installation-debian-13.md)** | Werkzeuge, unprivilegiertes Dienstkonto, isolierter systemd-Versuch, Prüfung aller drei Profile und Deinstallation. |
| **[06 – Laborbetrieb](docs/06-labor-0.0.1.md)** | Aufbau, Bedienung, HTTP-Vertrag, Tests, Rückfall und bewusste Grenzen von 0.0.1 und 0.0.2. |
| **[05 – Implementierungsplan v3 (verbindliche Arbeitsgrundlage `0.0.7`)](docs/05-implementierungsplan-v3.md)** | Aktuelle verbindliche Arbeitsgrundlage für die Umsetzung: `acme-dns`-Protokoll-DNS-Server + gesicherter Update-Webhook, **ausschließlich Let’s Encrypt (aktuelles ACME DNS-01)**, **strikte JSON-Absicherung (`schemas/` + `internal/jsonstrict`)**, **vollständige CRA-Schnittstellen, -Dokumente & -Siegel inkl. [`ppc-sealservice`](https://github.com/WPreier/ppc-sealservice) (`seals.ppc.at`)**, **Labor-Profile für `nginx`, `apache` & [`sedat`](https://github.com/WPreier/sedat)**, Abnahmekriterien & Meilensteine (`v0.1.0` → `v1.0.0`). |
| **[04 – Zweitprüfung des Plans](docs/04-zweitpruefung-plan.md)** | Befunde zu DNS, Webhook, Wiederanlauf, PQC, Bibliotheken und CRA mit Primärquellen (`0.0.4`). |
| **[02 – Implementierungsplan v2 (Detail-Referenz für Schemas & Repo-Struktur)](docs/02-implementierungsplan-v2.md)** | Ergänzende Detail-Referenz (Architekturdiagramm, JSON-Beispiele, `ppc-sealservice`-API-v1-Integration, Verbraucherprofile `nginx`/`apache`/`sedat`, vollständige Repository-Struktur & 4-Phasen-Detailplan, auf Stand `0.0.7` harmonisiert). |
| **[01 – Review-Bericht & Planbewertung](docs/01-review-bericht-planbewertung.md)** | Kritische Prüfung des Ausgangsplans (11 Befunde inkl. CRA-Nachprüfung + 7 beschlossene Start- & Scope-Entscheidungen). |
| **[03 – Aktivitäts- & Entscheidungsprotokoll](docs/03-aktivitaetsprotokoll.md)** | Chronologisches Arbeits- und Änderungsprotokoll aller durchgeführten Prüfungen, Entscheidungen und Releases. |
| **[Ausgangsplan (Baseline `0.0.1`)](docs/secure-acme-dns.plan.md)** | Ursprünglicher Detailplan (Governance, CA-Laufzeiten, rechtliche Prüfpunkte DSGVO/NISG 2026/CRA, Abnahmematrix). |
| **[KI-Reviewpaket (Baseline `0.0.1`)](docs/ki-reviewpaket.md)** | Kurzüberblick, offene Diskussionspunkte und ursprünglicher Prüfauftrag zum Ausgangsplan. |
| **[Changelog](CHANGELOG.md)** | Softwareversion [0.0.2](LAB_VERSION) und bisherige [Dokumentationsversionen](VERSION). |

---

## Autoren & Rollen

- **Entwickler / Projektleitung:** Wolfgang Preier
- **KI-Coautoren (keine Maintainer; alle Entscheidungen & Freigaben liegen bei Menschen):**
  - Ausgangsplan (`0.0.1`), Produktivkonzept und Prüfbriefing (`0.0.8`): GPT-6.3 Astra
  - Review-Bericht, Implementierungsplan v2, CRA-Vollausbau, JSON-Vertragssicherheit, `ppc-sealservice`-Integration & Verbraucherprofile (`0.0.2`–`0.0.3`, `0.0.5`–`0.0.7`): **Antigravity** (AI Co-Author, Google DeepMind AI Assistant)
  - Zweitprüfung und Implementierungsplan v3-Basis (`0.0.4`): **OpenAI Codex** (KI-Beitrag zur Dokumentation)

## Lizenz

Für die eigenen Projektinhalte einschließlich Dokumentation gilt die [Apache License, Version 2.0](LICENSE) (SPDX: `Apache-2.0`). Fremdkomponenten behalten ihre jeweiligen Lizenzen.
