# Prüfbriefing: Ist das Produktivkonzept für secure-acme-dns tragfähig?

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Prüfauftrag für eine unabhängige Zweitmeinung · Wolfgang Preier · 19.12.2026, Wien (MEZ) · [Dokumentation 0.0.9](../VERSION).** Dieses Blatt fasst die Pilotentscheidungen, Fristen und Nachweise ohne Chatverlauf oder Serverzugriff zusammen. Prüfgegenstand ist das [Produktivkonzept derselben Fassung](produktiv-acme-dns.plan.md). Kennzeichne, welche Unterlagen dir für den Abgleich vorliegen.

## 1. Ziel und Prüfgrenze

Prüfe auf Deutsch, ob die Rollen, Erneuerungsregeln und Freigabekriterien ausreichen, um später ein erstes echtes TLS-Zertifikat über **Let’s Encrypt und DNS-01** sicher zu betreiben. Benenne fehlende Entscheidungen und den jeweils kleinsten belastbaren Nachweis. Trenne die Frage „Ist der Plan schlüssig?“ von „Ist die Umsetzung abgenommen?“.

**Nur Dokumentenprüfung.** Kein Zugriff auf den Host, keine DNS-Abfragen oder Änderungen, keine Installation, keine CA-Verbindung (auch kein Staging), kein Code, Merge, Drive-Upload oder Kontakt zu Dritten. Nutze die unten bezeichneten Repository-Quellen, soweit verfügbar. Fehlende oder nicht aktuelle Belege ausdrücklich als solche kennzeichnen. Die Prüfung erteilt keine Betriebs- oder Rechtsfreigabe.

> **Sofortige Vorabaufgabe – NISG 2026:** Unabhängig vom Piloten jetzt Rechtsträger, Niederlassung und bereits erbrachte Dienste klären, insbesondere autoritatives DNS für Dritte. Bei ursprünglicher österreichischer Registrierungspflicht ist laut [Bundesamt für Cybersicherheit](https://www.bundesamt-cybersicherheit.gv.at/303/registrierung.html) der **4. Jänner 2027 (04.01.2027)** der späteste Termin. Zuständigkeit und Vertretung benennen, fristgerechte Registrierung oder begründete andere Einstufung belegen. Beides ist offen.

## 2. Ist-Stand und Beweiskraft

- **Mitgeteilter Serverbefund, kein Git-Nachweis:** Auf `acme-dns.wmd.at` (`185.44.54.102`) wurde ausschließlich das Labor **0.0.2** unter `/opt/secure-acme-lab/0.0.2` installiert und geprüft. `secure-acme-lab@nginx.service`, `secure-acme-lab@apache.service` und `secure-acme-lab@sedat.service` waren danach `inactive`. Der Host lauschte bei dieser Prüfung nur auf **Port 22**. Das ist eine Momentaufnahme, keine Aussage über den heutigen Netzstatus.
- **Laborbasis vor dem Dokumentationspatch:** [Commit `8a3c136`](https://github.com/WPreier/secure-acme-dns/tree/8a3c136a2766d86843b0ddf3d32814c99986f149) mit `LAB_VERSION` = `0.0.2` (unveröffentlicht) und damaliger `VERSION` = `0.0.7`. Der Tag `v0.0.2` bezeichnet frühere Planung, nicht den installierten Quellstand.
- **Dokumentationsstand auf `main`:** [`VERSION` = `0.0.9`](https://github.com/WPreier/secure-acme-dns/blob/main/VERSION), nach [0.0.8 am Commit `e3f404d`](https://github.com/WPreier/secure-acme-dns/commit/e3f404debb5729161a9524afc721b455f0b743ba). Beide Patches betreffen nur die Dokumentation. `LAB_VERSION` bleibt `0.0.2`.
- **Was das Labor zeigt:** Ein Profil pro Lauf, gemeinsames unprivilegiertes Betriebssystemkonto, private Netzwerkumgebung, Loopback, synthetische Namen unter `.lab.test`. **Pebble ist die lokale Test-CA, nicht Let’s Encrypt.** Der Laborablauf erprobt DNS-01, manuell angestoßene Erneuerung mit neuem Schlüssel, TXT-Bereinigung, frischen TLS-Handshake und Rückfall für nginx, Apache und SeDat. `activated` ist eine Momentbestätigung.
- **Was fehlt:** Öffentliche Delegation und unabhängiger zweiter DNS-Server, produktive Identitätstrennung, automatische ARI-Erneuerung, Eskalation und harte Sperre, rückrollgeschützter Zustand, signierte Produktpakete, Staging- und Produktivabnahme. Die lokale CRA-Auskunft ist keine Konformitätserklärung. `SAD-LAB-001` bezeichnet den fehlenden Schutz gegen alte Sicherungen, keine externe CVE.

## 3. Zu prüfender Produktivumfang

1. **Öffentliche Seite:** NS1 auf `acme-dns.wmd.at` und NS2 in einer unabhängigen Ausfallumgebung beantworten ausschließlich die delegierte Validierungszone über **UDP und TCP 53**. Keine Rekursion. DNS-Prozesse lesen nur; kein ACME-Kontoschlüssel und kein Auftragsbestand im öffentlichen Prozess. Der Hostname legt weder Zone noch Zertifikatsnamen fest. **DNSSEC:** Zone im Piloten unsigniert, kein DS in der Elternzone, kein dynamisches DNSSEC im eigenen Go-Responder.
2. **Private Seite:** Ein getrennt verwalteter Aussteller ist der einzige aktive Schreiber je Vertrauensbereich. Zielhost → Aussteller über privates, gegenseitig authentisiertes TLS 1.3 mit eigenen, entziehbaren Identitäten. Nur der Aussteller führt ACME über ausgehendes HTTPS, mit getrennten Konten, Schlüsseln und Vertrauen pro Umgebung. Er prüft Dienst, Host, Profilversion, Zertifikatsantrag (CSR), erlaubte Namen, Wildcards, Fälligkeit und Quoten.
3. **Lokale Seite:** Zeitgeber oder berechtigter Dienst → Unix-Socket mit Linux-Peer-UID. `POST /v1/renew` akzeptiert genau ein striktes JSON-Objekt bis 4 KiB mit `protocol_version`, `profile_id`, `order_id` (UUIDv4) und `requested_at` (±90 s). Keine freien Namen, TXT-Werte oder erzwungene Erneuerung. Der private TLS-Endschlüssel entsteht und bleibt auf dem Zielhost; nur der signierte CSR und die Auftragszuordnung gehen zum Aussteller. Regulärer Schlüsselwechsel im Erneuerungsfenster erlaubt, zusätzliche Freigabe bei sensiblen Profilen möglich.
4. **DNS-01 und Replikation:** Delegation per NS, fester CNAME von `_acme-challenge` zum genehmigten TXT-Ziel. CAA am Zertifikatsnamen prüfen. Der Aussteller berechnet den TXT-Wert selbst und sendet **signierte Snapshots per mTLS direkt an NS1 und NS2**. Beide prüfen Signatur und Zonen-Serial, übernehmen atomar und quittieren Serial und Inhalts-Hash. Die Signatur schützt den internen Zonenstand, nicht die öffentliche DNS-Antwort. Schon gültige passende Autorisierungen benötigen keinen neuen TXT.
5. **Vor CA-Bestätigung:** Maximaler Drift: **0 Serial-Schritte** zwischen Soll, Quittungen und beiden autoritativen SOA-Antworten. TXT auf beiden prüfen. Bei fehlendem NS2 oder NS1, Serial- oder Inhaltsabweichung, überschrittenem Replikationsbudget, unerwartetem DS oder `bogus` abbrechen und alarmieren, **keine CA-Bestätigung**. Das Zeitbudget vom Push bis zur letzten Übernahme je Zone vorab begrenzen und die Cache- und Prüfreserve vor Autorisierungsende einhalten. Als externe Sicht zählen nur zwei unabhängige validierende Resolver **außerhalb des eigenen Netzes** mit passender CNAME-Kette und TXT-Antwort.

**Zustandsautomat:**

- `202` erst nach dauerhafter Annahme beim Aussteller, höchstens eine aktive Bestellung je Profil. Bei Antwortverlust bekannte Order abgleichen. `outcome_unknown` **ohne Order-URL** sperrt das Profil für neue Orders, auch über Neustarts und neue IDs hinweg. Alarmieren. Ein berechtigter Operator prüft Konto, Orderstand, Rate-Limits und Certificate Transparency (CT). Fehlender CT-Eintrag ist kein Negativbeweis. Erst nach eindeutiger Zuordnung oder begründetem Abschluss darf er die Entsperrung dokumentieren und quittieren. Kein automatisches Nachbestellen.
- Rechte vor jedem Schritt prüfen. **Rechteentzug** sperrt Bestellung, neue TXT-Veröffentlichung, Challenge-Bestätigung, Finalisierung und Ausgabe. Eine alte Sicherung darf Rechte nicht reaktivieren. Der Aussteller darf weiterhin nach letzter Referenz nur seine belegten eigenen TXT-Werte entfernen. Fremde oder vorgefundene identische Werte bleiben erhalten.
- Bei fortbestehender Berechtigung das gültige Zertifikat **sofort ausliefern und aktivieren**. `cleanup_pending` ist ein eigener alarmierter Zustand mit Zuständigkeit und Wiedervorlage. Er kann neben `activated` bestehen und blockiert die Aktivierung nicht.
- Am Host Kette, Gültigkeit, Schlüssel, Serververwendung und exakte Namen prüfen. nginx/Apache wechseln atomar; SeDat benötigt wegen Landlock dieselben Datei-Inodes und eine gesicherte Rückkehr bei Teilwechsel. Nach Prüfung und Reload muss ein frischer Handshake mit dem richtigen TLS-Servernamen (SNI) die erwartete Generation und Kette liefern. Nur auf sichere, gültige Vorgänger zurückfallen.

**Nicht-Ziele:** Keine Umwidmung der Labor-Units, keine Übernahme von Testwurzeln, Schlüsseln oder Snapshots. Kein öffentlicher Webhook, keine freie `acme-dns`-Registrierung oder beliebigen DNS-Updates, keine Verwaltung der Hauptzone, keine eigene öffentliche CA, keine anderen CAs, kein EAB, keine vorgezogenen neuen Zertifikatsformate. RFC 2136/TSIG ist eine spätere Option, kein zweiter Pflichtweg für diesen Piloten.

## 4. Betreiberregeln, die getrennt zu prüfen sind

**Wann erneuern?** `B = notBefore`, `T = notAfter`, `L = T − B` aus dem echten Endzertifikat. ACME Renewal Information (ARI, RFC 9773) bevorzugen: Zufallstermin im gültigen Fenster dauerhaft sichern, auch über Neustarts. `Retry-After` bestimmt die nächste Abfrage. Vorgezogene Notfallfenster beachten. Ohne brauchbares Fenster den Abstand zu `B` **auf ganze Sekunden abrunden**: `B + ⌊2L/3⌋`, bei `L < 10 Tagen` stattdessen `B + ⌊L/2⌋`. Spätestens `T − Betriebsreserve` fällig; CA-Sperrfristen respektieren, gefährdete Reserve sofort melden. Ohne ARI und bei ausreichender Reserve ergeben 64 Tage **42 Tage 16 h**, 45 Tage **30 Tage** ab `B`. Rechenproben außerhalb des Piloten: 10 Tage → **576 000 s**, eine Sekunde weniger → **431 999 s**, 160 h → **80 h**.

**Wann warnen oder sperren?** Es zählt das tatsächlich per SNI ausgelieferte Zertifikat je Host, Profil, Dienst und Listener. Die feste Leiter gilt im Piloten nur für **Let’s Encrypt `classic` mit `L ≥ 30 Tage`** (Gesamtlaufzeit, ein Tag = 24 h). Unter 30 Tagen kein Pilot, bis die Kurzzeitklasse entschieden ist. Keine verkürzte Leiter aus v2 und keine zusätzliche Bestellung aufgrund einer Stufe.

| Frist | Verlangte Wirkung ohne bestätigten Ersatz |
|---|---|
| T−10d / T−5d | Prüfung 1 / 2 am Dienst, Fortschritt und Zuständigkeit klären. |
| T−2d / T−1d | Warnung 1 / 2 persönlich zustellen, Bereitschaft und Vertretung einbeziehen. |
| T−18h / T−12h / T−6h | Drei selbständige Fehler: Bereitschaft, Betriebsleitung, letzte Sperr- und Wiederanlaufprüfung. |
| Ab T, einschließlich Gleichheit | Nur die betroffene TLS-Bindung sperren. Keine neuen oder wiederaufgenommenen Handshakes, kein Ausweichen auf ein Standardzertifikat. Andere Bindungen, DNS und Ersatzbeschaffung bleiben funktionsfähig. |

Eine Stufe je Generation und Bindung nur einmal logisch zählen, Zustellung quittieren, Versäumtes als verspätet nachholen. Ab T hat die Sperrprüfung Vorrang.

**Ein Sperrweg statt der Eigenprüfung aus v3:** Der vom Agenten unabhängige `secure-acme-guard` sperrt neue Verbindungen am exklusiven TCP-Eingang der Bindung per lokaler Eingangsregel. Vorlauf für Messung, Schaltung und bereits begonnene Handshakes berücksichtigen. **Compare-and-Swap** unter demselben exklusiven Lock wie Aktivierung und Rückfall: vor jeder Sperre mit frischem vollständigem SNI-Handshake den SHA-256-Fingerabdruck des live ausgelieferten Endzertifikats mit dem der Zielgeneration des Timers vergleichen. Nur bei Übereinstimmung und Fälligkeit sperren. Ein alter Timer darf keinen Ersatz sperren. Bei Abweichung die Live-Generation neu prüfen, bei unklarem Befund sofort alarmieren.

**Graceful Drain:** Bereits aufgebaute TLS-Sitzungen laufen aus; Wiederaufnahme bleibt gesperrt. **Hard Close** ist eine spätere Option. Erst nach isolierter SNI-Prüfung der neuen Generation wieder öffnen und extern nachprüfen. **Restrisiko:** Ohne laufenden Guard können nginx, Apache und SeDat abgelaufene Zertifikate weiter ausliefern. Externe Überwachung von Lebenszeichen, SNI und Sperrwirkung alarmiert die Bereitschaft, setzt die Sperre aber nicht selbst durch. Ausfall und Schaltverzögerung prüfen, Restrisiko vor Freigabe ausdrücklich beurteilen.

## 5. Annahmen, Risiken und Abnahme

**Annahmen für die Prüfung:** Die Domaininhaber könnten eine eigene Zone delegieren und feste CNAME-Einträge setzen. Die Zielhosts könnten den Aussteller privat erreichen. Ein erstes Profil könnte mit einem Namen ohne Wildcard auskommen. Keine dieser Annahmen ist als Freigabe belegt.

**Offen:** Rechtsträger, Eigenbetrieb oder Dienst für Dritte, Zuständigkeit in Österreich, Domainrechte, Validierungszone, zweite Ausfallumgebung, Replikationsbudget, CAA, Ausstellerstandort und privater Netzweg. Zu entscheiden sind außerdem konkrete Testdomain, erstes Produktivprofil, CA-Konto, Akzeptanz des Guard-Restrisikos, Fristreserve, Wiederanlaufzeit, maximaler Datenverlust, Löschfristen, Bereitschaft und unabhängige Freigabe.

| Risiko | Geforderter Beleg vor Freigabe |
|---|---|
| Rechte reichen über das Profil hinaus, DNS-Sichten weichen ab | Falsche Identität oder zusätzlicher Name bleibt ohne Wirkung. Basisname und Wildcard teilen ggf. ein TXT-Ziel; parallele fremde Werte bleiben erhalten. Kein Bestätigen bei widersprüchlicher Delegation, DNSSEC-Fehler oder verzögerter Replikation. |
| Doppelauftrag, veralteter Zustand oder unbemerkter Ablauf | 100 gleiche Aufrufe ergeben einen Vorgang. Verlorene CA-Antwort, Absturz und alte Sicherung mit neuerem externem Richtlinienstand testen. Fristgrenzen vor, bei und nach T am echten TLS-Dienst messen, auch bei ausgefallenem Agenten. |
| Alarm oder Datenschutz versagt | Unabhängige DNS-/SNI-Proben, Timer, Uhr, Quoten, TXT-Reste, CT-Ausstellungen und Zustellung überwachen. Betriebslogs in Datei und Syslog ohne Namen, IPs, Schlüssel, TXT, CSR oder Rohdaten. Nur ein getrenntes, zugriffsgeschütztes Zuordnungsregister darf für Berechtigte eine opake Referenz zum Vorgang auflösen. Ausfall, Ersatzkanal, Löschung und Wiederherstellung belegen. |
| Ungeprüftes Paket oder vermeintliche Konformität | SemVer, Apache-2.0 und Fremdlizenzen, exakte Paket-Digests, signiertes Manifest, Herkunft, SBOM, VEX, Support und Offline-Updateprüfung belegen. Siegel ersetzen weder Bewertung noch CE. |
| Falsche Rechtsrolle oder verpasste Frist | DSGVO/GDPR-Datenregister einschließlich öffentlicher Certificate Transparency (CT), NIS2/NISG-Einstufung besonders bei autoritativem DNS für Dritte, CRA-Rolle und Anhang III Klasse I Nr. 9 prüfen. Je Tatbestand Auslöser, Kenntniszeit, Zuständigkeit, Frist und Beleg getrennt führen. Bestehende Pflichten nicht bis zur Produktion vertagen. |

**Meilensteine sind Prüfziele, keine Releases oder Freigaben:**

| Ziel | Erforderlicher Nachweis |
|---|---|
| `v0.1.0` Labor | Alle drei Verbraucher isoliert mit Pebble auf Debian 13 und Ubuntu 24.04 LTS: Ausstellung, Erneuerung, SNI, Bereinigung und Rückfall. |
| `v0.2.0` Härtung | Rechteentzug, Antwortverlust, Replikationsfehler, Restore, ARI, Ablaufgrenzen, Guard-Ausfall, Alarmierung und Wiederanlauf vor externen Tests erproben. |
| `v0.3.0` Staging | Gesondert genehmigte Testdomain bei Let’s Encrypt Staging, öffentliche DNS-Sicht, eigenes Konto und Testvertrauen, mindestens ein vollständiger automatischer Erneuerungszyklus. |
| `v1.0.0` Produktiventscheid | Unabhängige Abnahme genau der geprüften Pakete, Rechtsrolle und Notfallwege. Erst nach eigener Freigabe ein Profil bei Let’s Encrypt Produktion. Vor Ausweitung Auslieferung, Erneuerung, TXT-Bereinigung, Alarmierung und Rückfall nachweisen. |

**Abweichung zu Plan v3 (§§ 0, 4 und 5):** CRA-Vollnachweis, einschlägige CE-Kennzeichnung und `ppc-sealservice` sind nur bei **belegter Herstellerrolle** ein Gate für `v1.0.0`, nicht bei reinem Eigenbetrieb. Die Rolle muss in jedem Fall geklärt sein. Versiegelung ist eine Projektvorgabe für Hash-Nachweise außerhalb der Erneuerung, keine Rechtsfreigabe. Unabhängig vom Meilenstein CRA-Meldepflichten für erfasste Hersteller (Art. 14 seit 11.09.2026) von der allgemeinen Anwendung ab 11.12.2027 trennen. Fehlende Pflichtnachweise bedeuten Stopp.

## 6. Fragen an den Gegenleser

1. Was belegen Labor-Commit und Serverbefund jeweils, was ist nur Zielvorgabe? Wer kontrolliert DNS-Antwort, ACME-Order und Endschlüssel?
2. **NS2, DNSSEC und Replikation:** Wie prüfst du unabhängige Ausfallumgebung, Delegation ohne DS, signierten Snapshot-Push und externe Sicht? Was verhindert die CA-Bestätigung bei Serial-Drift oder fehlendem NS2?
3. `newOrder` ohne Antwort, Rechteentzug, geteiltes TXT-Ziel: Was bleibt gesperrt, wer darf entsperren oder aufräumen? Wann darf trotz `cleanup_pending` aktiviert werden?
4. Prüfe 10 und 30 Tage Laufzeit sowie jeweils eine Sekunde weniger. Was passiert bei Ausfall von T−19h bis T+1h, bei alter SNI-Auslieferung trotz neuer Datei und bei einem verspäteten Timer nach Wechsel? Unterscheide Wiederaufnahme und laufende Sitzung je Verbraucher.
5. Was ist wegen NISG sofort zu klären? Welche Nachweise fehlen je Meilenstein für DSGVO, NIS2 und CRA bei Eigenbetrieb, DNS für Dritte oder Herstellerrolle? Was müsste den Piloten stoppen?

**Antwortformat:**

1. **Kurzer Fragenteil:** Je Frage ein bis zwei Sätze. Planreife und wichtigste offene Entscheidung benennen, fehlende Belege markieren.
2. **Höchstens fünf priorisierte Befunde:** Jeweils Fundstelle, Tatsache oder Annahme, Auswirkung, kleinste Korrektur und messbares Abnahmekriterium. P0 = sofort bzw. vor externem Test, P1 = vor Produktivpilot, P2 = vor Ausweitung. Keine Sicherheits- oder Konformitätsgarantie.

## 7. Fundstellen im Repository

Für die Pilotvorgaben gilt das [Produktivkonzept 0.0.9](produktiv-acme-dns.plan.md) einschließlich der Abweichungen von v3. Die Tabelle verweist dagegen auf die [Laborbasis `8a3c136a2766d86843b0ddf3d32814c99986f149`](https://github.com/WPreier/secure-acme-dns/tree/8a3c136a2766d86843b0ddf3d32814c99986f149) und die damaligen Planungsquellen. Dieser Commit enthält weder das Produktivkonzept noch das Prüfbriefing.

| Pfad und Abschnitt | Wofür heranziehen |
|---|---|
| [README.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/README.md#L8-L25), [CHANGELOG.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/CHANGELOG.md#L13-L37), `LAB_VERSION`, `VERSION` | Labor, Planstand, historische Tag-Kollision. |
| [docs/06-labor-0.0.1.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/06-labor-0.0.1.md#L81-L250) §§ 3–6, [docs/07-installation-debian-13.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/07-installation-debian-13.md#L246-L443) §§ 6–9 | Manueller Ablauf, Grenzen, isolierte Unit-Vorlage. Anleitung ist kein Installationsprotokoll. |
| [schemas/profiles-config.schema.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/schemas/profiles-config.schema.json), [schemas/webhook-renew-request.schema.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/schemas/webhook-renew-request.schema.json) | Feste Pebble-Umgebung und vier zulässige Eingabefelder. |
| [tests/integration/lab_test.go](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/tests/integration/lab_test.go#L161-L234), `internal/consumer/real_test.go` | Umfang der Laborprüfungen, kein Nachweis eines Produktivlaufs. |
| [docs/05-implementierungsplan-v3.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/05-implementierungsplan-v3.md#L13-L88) §§ 0–5 | Ausgangspunkt für DNS, CA, Identitäten, Aktivierung, CRA und Abnahme; Pilotabweichungen siehe oben. |
| [docs/secure-acme-dns.plan.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/secure-acme-dns.plan.md#L179-L379) §§ 6–10, [docs/02-implementierungsplan-v2.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/02-implementierungsplan-v2.md#L206-L212) §§ 0, 3.4, [docs/04-zweitpruefung-plan.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/04-zweitpruefung-plan.md) | ARI, Stufen, Kurzzeitkonflikt, Grenzen des Guard-Timers, Rechtsquellen und Freigaberegeln. |
| [SECURITY.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/SECURITY.md), [sbom/openvex-0.2.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/sbom/openvex-0.2.json), `schemas/cra-status.schema.json`, `LICENSE`, `NOTICE` | Meldeweg, fehlender Rückrollschutz, Grenzen der Selbstauskunft und Lizenzbelege. |
