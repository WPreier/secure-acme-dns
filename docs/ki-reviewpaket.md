# secure-acme-dns – Wiedereinstieg und KI-Prüfauftrag

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Stand: 13.12.2026, Wien (MEZ).** Es gibt einen [Implementierungsplan](secure-acme-dns.plan.md), noch keine Software. Alle zehn Arbeitspakete sind offen. Ausschließlich der Plan beschreibt den vorgesehenen Umfang. Dieses Blatt ist eine Lesehilfe mit Prüfauftrag und **nicht beschlossenen Vorschlägen**.

**Plan-Autoren:** Wolfgang Preier (Entwickler) und GPT‑6.3 Astra (KI-Coautor des Plans, kein Maintainer). **Lizenzwahl:** [Apache License 2.0](../LICENSE), SPDX `Apache-2.0`. Fremdlizenzen und Rechte am Beitrag sind separat zu prüfen.

## Wiedereinstieg

1. **Ziel:** Viele Debian- und Ubuntu-Hosts sollen Zertifikate über Let’s Encrypt und DNS-01 erneuern, ohne DNS-Zugangsdaten auf den Hosts zu verteilen.
2. **Empfehlung im Plan:** Ein lokaler Webhook am Unix-Socket prüft Dienstidentität und gegenseitiges TLS. Der Host behält seinen privaten Schlüssel. Ein getrennt verwalteter Aussteller prüft den Zertifikatsantrag gegen feste Profile und setzt gezielt TXT-Werte in einer delegierten Validierungszone.
3. **Sicherheitsgrenze:** Root kann lokale Identitäten benutzen. Der Aussteller begrenzt den Schaden auf zugewiesene Profile, schützt aber nicht vor seinem eigenen Administrator. Eine unabhängige Instanz muss die wirksamen Rechte kontrollieren, wenn auch dieser Administrator außerhalb des Vertrauens liegt.
4. **Nächster Schritt nach dem Lesen:** Entscheidungen aus Abschnitt 1 festhalten. Erst nach gesondertem Auftrag beginnt die Umsetzung. `0.0.1` ist als Laborversion geplant, kein Release und keine Freigabe für echte Domains.

### Was beim Review leicht verwechselt wird

- **CA-Profil und Laufzeit:** [LE-Profile](https://letsencrypt.org/docs/profiles/) und [Zeitplan](https://letsencrypt.org/upcoming-features/): `classic` in Produktion derzeit 90 Tage, angekündigt 64 ab 10.02.2027 und 45 ab 16.02.2028 für neue und erneuerte Zertifikate. [Staging](https://community.letsencrypt.org/t/64-day-certificates-on-the-classic-profile-in-staging/252148) hat bereits 64 Tage. `tlsserver` hat 45 Tage, `shortlived` 160 h. Keine rückwirkende Verkürzung.
- **Erneuern und Überwachen:** Früh nach [ARI](https://www.rfc-editor.org/rfc/rfc9773.html) erneuern, ohne nutzbares Fenster nach zwei Dritteln der gemessenen Laufzeit, unter zehn Tagen zur Hälfte. Die folgenden Betreiberfristen sind weder ein Bestellplan noch eine CA-Vorschrift.
- **Lokale Fristen:** Für `T = notAfter` des tatsächlich ausgelieferten Zertifikats spätestens T−10d Prüfung 1, T−5d Prüfung 2, T−2d Warnung 1, T−1d Warnung 2, T−18h, T−12h und T−6h je ein Fehler. Ab T sperrt der TLS-Verbraucher nur die betroffene Host-/Profilbindung ohne gültigen Ersatz. DNS und Erneuerung bleiben verfügbar. 160 h reichen nicht für zehn Tage Vorlauf: sofort prüfen, Lücke ausweisen, kein regulärer Einsatz unter dieser Vorgabe.
- **PQC:** [ML-DSA-44 für ACME-Konten in Staging](https://community.letsencrypt.org/t/ml-dsa-acme-account-keys/254613), das dort gelistete, noch nicht allgemein verfügbare `mtcshortlived` und ein hybrider TLS-Schlüsselaustausch sind drei verschiedene Befunde. [Anfang Februar 2027](https://letsencrypt.org/2026/12/03/crypto-algorithms) ist ein Ziel für MTCs, keine Zusage öffentlicher Zertifikate. Abweichende ISRG-Angaben und Folgen für die Anwendung: Abschnitt 5.

### Was noch zu entscheiden ist

- **Zuerst:** Darf Host-Root im regulären Erneuerungsfenster den Schlüssel eines eigenen Profils wechseln? Empfehlung: für normale Profile ja, für besonders schützenswerte Profile nur mit unabhängig bestätigtem neuen Schlüssel. Die zweite Variante braucht einen auch im Notfall verfügbaren Freigabeweg.
- Welche DNS-Betreiber können die Rechte serverseitig auf einzelne TXT-Ziele begrenzen? Welche Namen, Wildcards und Verbraucherdienste sollen zum ersten Profil gehören?
- Welcher TLS-Verbraucher kann eine einzelne Bindung auch bei Ausfall des Agenten sperren? Wer nimmt Sperre und Wiederanlauf ab?
- Wer betreibt welche Dienste für wen und wer vertreibt die Software? Österreich ist eine Annahme. Bereits bestehende Betreiberpflichten nicht bis zum Pilotbetrieb vertagen.
- Wer quittiert private Änderungshinweise, vertritt die zuständige Person und gibt unabhängig frei? Welche Ausfallreserve ist nötig? Öffentliche Kontaktdaten erst nach ausdrücklicher Bestätigung aufnehmen.

## Vorschläge zur Diskussion

P0 bedeutet „vor einer Architekturentscheidung prüfen“, P1 „vor Ausweitung des Piloten bewerten“. Die Priorität ist eine Empfehlung, kein zusätzlicher Auftrag.

| Priorität und Idee | Warum ergänzen? | Abnahmekriterium bei Annahme |
|---|---|---|
| P0 · Rechtevergleich vor jeder Profiländerung | Eine kleine Änderung an einem Alias oder einer DNS-Berechtigung kann weitere Namen betreffen. Die Prüfung sollte Sollrechte und tatsächlich erreichbare Ziele getrennt zeigen. | Im synthetischen Inventar werden ein zweites Profil am selben TXT-Ziel, ein zu weit gefasstes Zonenrecht und die Kopplung von Basisname und Wildcard sichtbar. Unbestätigte Erweiterungen oder fehlende Belege blockieren die Aktivierung. |
| P0 · Unabhängiger Stand für die Wiederherstellung | Eine ältere Sicherung kann korrekt signiert sein und trotzdem einen inzwischen gesperrten Host wieder zulassen. | Nach einem simulierten Entzug und Rückspielen einer älteren Sicherung erkennt der Aussteller die veraltete Freigabeversion anhand eines getrennt verwahrten aktuellen Nachweises. Bei Abweichung oder fehlendem Nachweis bleiben Bestellungen und DNS-Änderungen gesperrt, bis der Abgleich abgeschlossen ist. |
| P1 · Erneuerungsreserve je Domain | Die Restlaufzeit allein berücksichtigt weder Rückstau noch gemeinsam verbrauchte CA-Kontingente. | Eine Offline-Probe mit synthetischen Kontingenten, CA-Ausfall und Wiederanlauf nennt das erste gefährdete Profil und den Engpass. Eine gestaffelte statt gleichzeitige Erstausstellung verändert die Prognose nachvollziehbar. |
| P1 · Gemischte Versionsstände proben | In einer Flotte werden Aussteller und Hosts selten gleichzeitig aktualisiert. | Ab der zweiten Version beide Kombinationen aus bisherigem und neuem Agenten bzw. Aussteller testen. Nicht unterstützte Kombinationen stoppen vor Seiteneffekten; ein Rollback verdoppelt keinen Auftrag. |

## Prüfauftrag für eine unabhängige Zweitmeinung

**Weitergabe:** Dieses Blatt, Plan und `LICENSE` aus demselben Git-Commit verwenden. Keine Zugangsdaten, Kundennamen, echten Zonen, Schlüssel, Protokolle oder internen Links beifügen. Die folgenden Fragen sind direkt als Prüfauftrag verwendbar.

> Prüfe den Plan auf Deutsch, ausschließlich anhand der Unterlagen. Implementiere nichts, greife nicht auf Systeme zu und kontaktiere niemanden. Unterscheide belegte Fakten, Annahmen, Empfehlungen und offene Fragen. Bewerte die Vorschläge oben erst nach deiner unabhängigen Einschätzung.
>
> 1. **Architektur (Abschnitte 1–4):** Welche Entscheidung muss außerhalb des betroffenen Hosts fallen? Gibt es eine einfachere Variante mit denselben nachweisbaren Vertrauensgrenzen?
> 2. **DNS und ACME (5–6):** Verfolge je einen Auftrag für Basisname und Wildcard bis zur Bereinigung. Was bleibt nach verloren gegangener CA-Antwort, Neustart oder Entzug eindeutig zuordenbar? Wann muss das System anhalten?
> 3. **Zeit und Betrieb (5–9):** Rechne ARI-Ausfall, 160 h Laufzeit, verpasste Stufen, Uhrsprung, Neustart und doppelte Zustellung durch. Was passiert, wenn nur die neue Datei vorliegt? Woran ist ab T die echte Sperre genau einer Bindung und danach die sichere Rückkehr erkennbar?
> 4. **PQC (5, 9):** Unterscheide Kontosignatur, Endschlüssel, CA-Nachweis und TLS-Gruppe. Welcher Beleg fehlt zwischen Pilot, Produktion und tatsächlichem Clientvertrauen?
> 5. **Recht und Pflege (8, 10):** Trenne Betreiber, Hersteller und weitere Rollen. Welche Tatsachen fehlen für DSGVO, NIS2 bzw. CRA? Nenne je relevanter Pflicht Auslöser, Fristbeginn und Quelle. Prüfe die Bedingungen für die Weitergabe mit Fremdkomponenten. Kennzeichne nicht verifizierbare Tagesstände.
> 6. **Änderung und Freigabe (9–10):** Verfolge eine geänderte CA-Frist bis zur persönlichen Quittung, zum Test und zur unabhängigen Freigabe. Was passiert bei stummer Quelle, fehlendem Pflichtlauf, manuellem Release oder abweichendem Paket? Welche GitHub-Funktion hängt vom Tarif ab?
>
> **Antwortformat:** Höchstens fünf Befunde, jeweils mit Priorität, Planabschnitt, Begründung, Auswirkung, kleinstem Änderungsvorschlag und überprüfbarem Abnahmekriterium. Schließe mit der wichtigsten Nutzerentscheidung und einer begründeten Gegenposition zur bevorzugten Architektur. Keine Sicherheits- oder Konformitätsgarantie.

**Referenzen:** [Plan einschließlich Quellen und Abnahmematrix](secure-acme-dns.plan.md) · [DNS-01](https://www.rfc-editor.org/rfc/rfc8555.html#section-8.4) · [Erneuerungsfenster](https://www.rfc-editor.org/rfc/rfc9773.html) · [GitHub-Pflichtprüfungen](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) · [DSGVO](https://eur-lex.europa.eu/eli/reg/2016/679/oj/deu) · [NISG 2026](https://www.ris.bka.gv.at/Dokumente/BgblAuth/BGBLA_2025_I_94/BGBLA_2025_I_94.html) · [CRA](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/deu).
