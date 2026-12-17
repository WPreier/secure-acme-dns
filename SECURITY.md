<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sicherheit im Labor 0.0.2

Nur für isolierte Tests mit synthetischen Namen und einem eigenen Laborbenutzer.
Die Test-CA und ihre Verwaltungsoberfläche sind **kein öffentlicher Vertrauensanker**.
Weder Zertifikate noch Schlüssel, Profile und Zustandsdateien in echte Dienste
übernehmen. Die Prozesse teilen eine UID. Ein anderer Prozess dieser UID ist
nicht vom Labor abgeschottet.

## Vertraulich melden

Keine Vorfallsdetails, Schlüssel, TXT-Werte, Zertifikate, Zustandsdateien oder
personenbezogenen Daten in Issues, Pull Requests oder CI-Protokolle stellen.
Falls im Repository unter „Security“ die private Meldung angeboten wird, diesen
Weg verwenden. Andernfalls zunächst über die zuständige Projektleitung einen
vertraulichen Rückkanal vereinbaren – ohne technische Einzelheiten. Die
Autorenanschrift ist kein Sicherheitskontakt. Ein ständig betreuter Meldekanal
und dessen Stellvertretung sind vor einem produktiven Einsatz zu bestätigen.

Für die erste Einordnung reichen Version, Build-Prüfsumme, betroffener
Laborbaustein, beobachtete Auswirkung und Zeitpunkt mit Zeitzone. Die
Projektleitung dokumentiert Eingang und Zuständigkeit, klärt Betroffenheit
und Abhilfe mit Entwicklung und ggf. Upstream und koordiniert Nutzerhinweise
sowie die vertrauliche Offenlegung. Das Labor versendet keine automatischen Meldungen.

## Grenzen und Nachweise

- Für diese Laborfassung gibt es keine Produktionsfreigabe, Supportfrist,
  signierte Updatequelle, CE-Erklärung oder CRA-Konformitätszusage.
- `secure-acme-cli cra-info --json`, `sbom`, `licenses` und `vex` lesen lokale
  Builddaten. Das eingebettete VEX beschreibt die bekannte Laborgrenze
  `SAD-LAB-001` (kein Rückrollschutz). Es ist keine vollständige Bewertung
  der Komponenten und kein aktueller externer Datenbestand.
- Bei unbekanntem Auftragsausgang oder unsicherem Speicher keine zweite
  Bestellung erzwingen. Status prüfen, Versuch beenden und mit frischem
  Labor beginnen. Keine alte Sicherung als gültigen Schreibstand einspielen.

Die Projektleitung muss vor Weitergabe die Rechtsrolle klären. Für erfasste
Hersteller regelt [Art. 14 CRA](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/deu)
die Meldung aktiv ausgenutzter Schwachstellen und schwerwiegender Vorfälle
über die ENISA-Meldeplattform: Frühwarnung spätestens 24 Stunden und
Hauptmeldung spätestens 72 Stunden ab Kenntnis. Abschluss bei Schwachstellen
spätestens 14 Tage nach Verfügbarkeit einer Abhilfe oder Minderung, bei
schwerwiegenden Vorfällen binnen eines Monats nach der Hauptmeldung.
Nutzerinformation, Vertretung und die konkrete Anwendbarkeit sind gesondert
zu prüfen. Siehe [Nachweisplan](docs/05-implementierungsplan-v3.md).
