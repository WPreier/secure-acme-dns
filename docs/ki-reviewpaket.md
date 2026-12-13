# secure-acme-dns – Wiedereinstieg und KI-Prüfauftrag

**Stand: 13.12.2026, Wien (MEZ).** Es gibt einen [Implementierungsplan](secure-acme-dns.plan.md), noch keine Software. Alle zehn Arbeitspakete sind offen. Ausschließlich der Plan beschreibt den vorgesehenen Umfang. Dieses Blatt ist eine Lesehilfe mit Prüfauftrag und **nicht beschlossenen Vorschlägen**.

## Wiedereinstieg

1. **Ziel:** Viele Debian- und Ubuntu-Hosts sollen Zertifikate über Let’s Encrypt und DNS-01 erneuern, ohne DNS-Zugangsdaten auf den Hosts zu verteilen.
2. **Empfehlung im Plan:** Ein lokaler Webhook am Unix-Socket prüft Dienstidentität und gegenseitiges TLS. Der Host behält seinen privaten Schlüssel. Ein getrennt verwalteter Aussteller prüft den Zertifikatsantrag gegen feste Profile und setzt gezielt TXT-Werte in einer delegierten Validierungszone.
3. **Sicherheitsgrenze:** Root kann lokale Identitäten benutzen. Der Aussteller begrenzt den Schaden auf zugewiesene Profile, schützt aber nicht vor seinem eigenen Administrator. Eine unabhängige Instanz muss die wirksamen Rechte kontrollieren, wenn auch dieser Administrator außerhalb des Vertrauens liegt.
4. **Nächster Schritt nach dem Lesen:** Entscheidungen aus Abschnitt 1 festhalten. Erst nach gesondertem Auftrag beginnt die Umsetzung. `0.0.1` ist als Laborversion geplant, kein Release und keine Freigabe für echte Domains.

### Was noch zu entscheiden ist

- **Zuerst:** Darf Host-Root im regulären Erneuerungsfenster den Schlüssel eines eigenen Profils wechseln? Empfehlung: für normale Profile ja, für besonders schützenswerte Profile nur mit unabhängig bestätigtem neuen Schlüssel. Die zweite Variante braucht einen auch im Notfall verfügbaren Freigabeweg.
- Welche DNS-Betreiber können die Rechte serverseitig auf einzelne TXT-Ziele begrenzen? Welche Namen, Wildcards und Verbraucherdienste sollen zum ersten Profil gehören?
- Wer betreibt welche Dienste für wen, wer vertreibt die Software und unter welcher Lizenz? Österreich ist eine Annahme. Bereits bestehende Betreiberpflichten nicht bis zum Pilotbetrieb vertagen.
- Wer kann unabhängig freigeben, Störungen übernehmen und Wiederherstellung testen? Welche Ausfallreserve ist für die kürzesten Zertifikate nötig?

## Vorschläge zur Diskussion

P0 bedeutet „vor einer Architekturentscheidung prüfen“, P1 „vor Ausweitung des Piloten bewerten“. Die Priorität ist eine Empfehlung, kein zusätzlicher Auftrag.

| Priorität und Idee | Warum ergänzen? | Abnahmekriterium bei Annahme |
|---|---|---|
| P0 · Rechtevergleich vor jeder Profiländerung | Eine kleine Änderung an einem Alias oder einer DNS-Berechtigung kann weitere Namen betreffen. Die Prüfung sollte Sollrechte und tatsächlich erreichbare Ziele getrennt zeigen. | Im synthetischen Inventar werden ein zweites Profil am selben TXT-Ziel, ein zu weit gefasstes Zonenrecht und die Kopplung von Basisname und Wildcard sichtbar. Unbestätigte Erweiterungen oder fehlende Belege blockieren die Aktivierung. |
| P0 · Unabhängiger Stand für die Wiederherstellung | Eine ältere Sicherung kann korrekt signiert sein und trotzdem einen inzwischen gesperrten Host wieder zulassen. | Nach einem simulierten Entzug und Rückspielen einer älteren Sicherung erkennt der Aussteller die veraltete Freigabeversion anhand eines getrennt verwahrten aktuellen Nachweises. Bei Abweichung oder fehlendem Nachweis bleiben Bestellungen und DNS-Änderungen gesperrt, bis der Abgleich abgeschlossen ist. |
| P1 · Erneuerungsreserve je Domain | Die Restlaufzeit allein berücksichtigt weder Rückstau noch gemeinsam verbrauchte CA-Kontingente. | Eine Offline-Probe mit synthetischen Kontingenten, CA-Ausfall und Wiederanlauf nennt das erste gefährdete Profil und den Engpass. Eine gestaffelte statt gleichzeitige Erstausstellung verändert die Prognose nachvollziehbar. |
| P1 · Gemischte Versionsstände proben | In einer Flotte werden Aussteller und Hosts selten gleichzeitig aktualisiert. | Ab der zweiten Version beide Kombinationen aus bisherigem und neuem Agenten bzw. Aussteller testen. Nicht unterstützte Kombinationen stoppen vor Seiteneffekten; ein Rollback verdoppelt keinen Auftrag. |

## Prüfauftrag für eine unabhängige Zweitmeinung

**Weitergabe:** Nur dieses Blatt und den Plan aus demselben Git-Commit verwenden. Keine Zugangsdaten, Kundennamen, echten Zonen, Schlüssel, Protokolle oder internen Links beifügen. Die folgenden Fragen sind direkt als Prüfauftrag verwendbar.

> Prüfe den Plan auf Deutsch, ausschließlich anhand der Unterlagen. Implementiere nichts, greife nicht auf Systeme zu und kontaktiere niemanden. Unterscheide belegte Fakten, Annahmen, Empfehlungen und offene Fragen. Bewerte die Vorschläge oben erst nach deiner unabhängigen Einschätzung.
>
> 1. **Architektur (Abschnitte 1–4):** Welche Entscheidung muss außerhalb des betroffenen Hosts fallen? Gibt es eine einfachere Variante mit denselben nachweisbaren Vertrauensgrenzen?
> 2. **DNS und ACME (5–6):** Verfolge je einen Auftrag für Basisname und Wildcard bis zur Bereinigung. Was bleibt nach verloren gegangener CA-Antwort, Neustart oder Entzug eindeutig zuordenbar? Wann muss das System anhalten?
> 3. **Betrieb (6–9):** Wie erkennt der Betreiber ein erfolgreich erneuertes, aber nicht ausgeliefertes Zertifikat? Reichen die bereinigten Nachweise für Wiederanlauf und Meldungen aus?
> 4. **Recht und Pflege (8, 10):** Trenne Betreiber, Hersteller und weitere Rollen. Welche Tatsachen fehlen für DSGVO, NIS2 bzw. CRA? Nenne je relevanter Pflicht Auslöser, Fristbeginn und Quelle. Kennzeichne nicht verifizierbare Tagesstände.
> 5. **Freigabe (9–10):** Welche unabhängige Kontrolle verhindert, dass ein fehlender Pflichtlauf, ein manuelles Release oder ein anderer Paketinhalt als freigegeben gilt? Welche GitHub-Funktion hängt vom Tarif ab?
>
> **Antwortformat:** Höchstens fünf Befunde, jeweils mit Priorität, Planabschnitt, Begründung, Auswirkung, kleinstem Änderungsvorschlag und überprüfbarem Abnahmekriterium. Schließe mit der wichtigsten Nutzerentscheidung und einer begründeten Gegenposition zur bevorzugten Architektur. Keine Sicherheits- oder Konformitätsgarantie.

**Referenzen:** [Plan einschließlich Quellen und Abnahmematrix](secure-acme-dns.plan.md) · [DNS-01](https://www.rfc-editor.org/rfc/rfc8555.html#section-8.4) · [Erneuerungsfenster](https://www.rfc-editor.org/rfc/rfc9773.html) · [GitHub-Pflichtprüfungen](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) · [DSGVO](https://eur-lex.europa.eu/eli/reg/2016/679/oj/deu) · [NISG 2026](https://www.ris.bka.gv.at/Dokumente/BgblAuth/BGBLA_2025_I_94/BGBLA_2025_I_94.html) · [CRA](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/deu).
