<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Changelog

Alle wesentlichen Änderungen an **secure-acme-dns** werden nach [SemVer 2.0.0](https://semver.org/lang/de/) dokumentiert.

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
