<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
-->

# Aktivitäts- & Entscheidungsprotokoll (`secure-acme-dns`)

Dieses Protokoll dokumentiert transparent und chronologisch alle Prüfungen, Entscheidungen, Dokumentations- und Code-Änderungen im Repository `WPreier/secure-acme-dns`.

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
