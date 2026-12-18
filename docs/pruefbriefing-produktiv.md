# Prüfbriefing: Ist das Produktivkonzept für secure-acme-dns tragfähig?

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Prüfauftrag für eine unabhängige Zweitmeinung · Wolfgang Preier · 18.12.2026, Wien (MEZ) · [Dokumentation 0.0.8](../VERSION).** Dieses Blatt enthält den Prüfauftrag, den bekannten Stand und den Vorschlag. Es setzt weder einen Chatverlauf noch Zugriff auf den Server voraus. Der [ausführliche Konzeptentwurf](produktiv-acme-dns.plan.md) ist optional.

## 1. Ziel und Prüfgrenze

Prüfe auf Deutsch, ob die vorgeschlagenen Rollen, Erneuerungsregeln und Freigabekriterien ausreichen, um später ein erstes echtes TLS-Zertifikat über **Let’s Encrypt und DNS-01** sicher zu betreiben. Benenne fehlende Entscheidungen und den jeweils kleinsten belastbaren Nachweis. Trenne die Frage „Ist der Plan schlüssig?“ von „Ist die Umsetzung abgenommen?“.

**Nur Dokumentenprüfung.** Kein Zugriff auf den Host, keine DNS-Abfragen oder Änderungen, keine Installation, keine CA-Verbindung (auch kein Staging), kein Code, Merge, Drive-Upload oder Kontakt zu Dritten. Nutze die unten bezeichneten Repository-Quellen, soweit verfügbar. Fehlende oder nicht aktuelle Belege ausdrücklich als solche kennzeichnen. Die Prüfung erteilt keine Betriebs- oder Rechtsfreigabe.

## 2. Ist-Stand und Beweiskraft

- **Mitgeteilter Serverbefund, kein Git-Nachweis:** Auf `acme-dns.wmd.at` (`185.44.54.102`) wurde ausschließlich das Labor **0.0.2** unter `/opt/secure-acme-lab/0.0.2` installiert und geprüft. `secure-acme-lab@nginx.service`, `secure-acme-lab@apache.service` und `secure-acme-lab@sedat.service` waren danach `inactive`. Der Host lauschte bei dieser Prüfung nur auf **Port 22**. Das ist eine Momentaufnahme, keine Aussage über den heutigen Netzstatus.
- **Geprüfte Laborbasis:** `WPreier/secure-acme-dns` am Commit `8a3c136a2766d86843b0ddf3d32814c99986f149`. Dort steht `LAB_VERSION` auf `0.0.2` (unveröffentlicht) und `VERSION` auf `0.0.7`. Der Dokumentationspatch `0.0.8` ändert nur die Unterlagen. Der Tag `v0.0.2` bezeichnet frühere Planung, nicht den installierten Quellstand.
- **Was das Labor zeigt:** Ein Profil pro Lauf, gemeinsames unprivilegiertes Betriebssystemkonto, private Netzwerkumgebung, Loopback, synthetische Namen unter `.lab.test`. **Pebble ist die lokale Test-CA, nicht Let’s Encrypt.** Der Laborablauf erprobt DNS-01, manuell angestoßene Erneuerung mit neuem Schlüssel, TXT-Bereinigung, frischen TLS-Handshake und Rückfall für nginx, Apache und SeDat. `activated` ist eine Momentbestätigung.
- **Was fehlt:** Öffentliche Delegation und unabhängiger zweiter DNS-Server, produktive Identitätstrennung, automatische ARI-Erneuerung, Eskalation und harte Sperre, rückrollgeschützter Zustand, signierte Produktpakete, Staging- und Produktivabnahme. Die lokale CRA-Auskunft ist keine Konformitätserklärung. `SAD-LAB-001` bezeichnet den fehlenden Schutz gegen alte Sicherungen, keine externe CVE.

## 3. Zu prüfender Produktivumfang

1. **Öffentliche Seite:** Auf `acme-dns.wmd.at` soll ein eigener autoritativer DNS-Responder ausschließlich eine delegierte Validierungszone über **UDP und TCP 53** beantworten. Keine Rekursion. Ein zweiter Nameserver in einer unabhängigen Ausfallumgebung soll dieselbe geprüfte Zonenansicht erhalten. DNS-Prozesse lesen diese nur; kein ACME-Kontoschlüssel und kein Auftragsbestand im öffentlichen Prozess. Der Hostname legt weder Zone noch Zertifikatsnamen fest.
2. **Private Seite:** Ein getrennt verwalteter Aussteller ist der einzige aktive Schreiber je Vertrauensbereich. Zielhost → Aussteller über privates, gegenseitig authentisiertes TLS 1.3 mit eigenen, entziehbaren Identitäten. Nur der Aussteller führt ACME über ausgehendes HTTPS, mit getrennten Konten, Schlüsseln und Vertrauen pro Umgebung. Er prüft Dienst, Host, Profilversion, Zertifikatsantrag (CSR), erlaubte Namen, Wildcards, Fälligkeit und Quoten.
3. **Lokale Seite:** Zeitgeber oder berechtigter Dienst → Unix-Socket mit Linux-Peer-UID. `POST /v1/renew` akzeptiert genau ein striktes JSON-Objekt bis 4 KiB mit `protocol_version`, `profile_id`, `order_id` (UUIDv4) und `requested_at` (±90 s). Keine freien Namen, TXT-Werte oder erzwungene Erneuerung. Der private TLS-Endschlüssel entsteht und bleibt auf dem Zielhost; nur der signierte CSR und die Auftragszuordnung gehen zum Aussteller. Regulärer Schlüsselwechsel im Erneuerungsfenster erlaubt, zusätzliche Freigabe bei sensiblen Profilen möglich.
4. **DNS-01:** Die Elternzone delegiert die Validierungszone per NS. Für jeden zulässigen Namen führt ein fester CNAME von `_acme-challenge` zu genau einem freigegebenen TXT-Ziel. CAA am Zertifikatsnamen prüfen. Bei Bedarf berechnet der Aussteller den Wert selbst. Vor CA-Bestätigung müssen alle zuständigen autoritativen Server und zwei unabhängige validierende Resolver ihn extern sehen. Negative Caches und Autorisierungsfrist beachten. Nach Abschluss nur den eigenen Wert nach letzter Referenz entfernen. Bereits gültige Autorisierungen benötigen keinen neuen TXT.
5. **Zustand und Aktivierung:** `202` erst nach dauerhafter Annahme beim Aussteller. Nur ein aktiver Auftrag je Profil. Unklare CA-Antwort abgleichen, keine blinde Neubestellung. Ungeklärte Bereinigung bleibt sichtbar. Alte Sicherung darf entzogene Rechte nicht reaktivieren. Am Host Kette, Gültigkeit, Schlüssel, Serververwendung und exakte Namen prüfen. nginx/Apache wechseln atomar; SeDat benötigt wegen Landlock dieselben Datei-Inodes und eine gesicherte Rückkehr bei Teilwechsel. Nach Prüfung und Reload muss ein frischer Handshake mit dem richtigen TLS-Servernamen (SNI) die erwartete Kette liefern. Nur auf sichere, gültige Vorgänger zurückfallen.

**Nicht-Ziele:** Keine Umwidmung der Labor-Units, keine Übernahme von Testwurzeln, Schlüsseln oder Snapshots. Kein öffentlicher Webhook, keine freie `acme-dns`-Registrierung oder beliebigen DNS-Updates, keine Verwaltung der Hauptzone, keine eigene öffentliche CA, keine anderen CAs, kein EAB, keine vorgezogenen neuen Zertifikatsformate. RFC 2136/TSIG ist eine spätere Option, kein zweiter Pflichtweg für diesen Piloten.

## 4. Betreiberregeln, die getrennt zu prüfen sind

**Wann erneuern?** `B = notBefore`, `T = notAfter`, `L = T − B` aus dem echten Endzertifikat. ACME Renewal Information (ARI, RFC 9773) bevorzugen: Zufallstermin im gültigen Fenster dauerhaft sichern, auch über Neustarts. `Retry-After` bestimmt die nächste Abfrage. Vorgezogene Notfallfenster beachten. Ohne brauchbares Fenster `B + 2L/3`, bei `L < 10 Tagen` stattdessen `B + L/2`. Spätestens `T − Betriebsreserve` fällig; CA-Sperrfristen respektieren, gefährdete Reserve sofort melden. Ohne ARI und bei ausreichender Reserve ergeben 64 Tage **42 Tage 16 h**, 45 Tage **30 Tage**, 160 h **80 h** ab `B`.

**Wann warnen oder sperren?** Es zählt das tatsächlich per SNI ausgelieferte Zertifikat je Host, Profil, Dienst und Listener. Die folgenden Stufen lösen keine zusätzliche Bestellung aus:

| Frist | Verlangte Wirkung ohne bestätigten Ersatz |
|---|---|
| T−10d / T−5d | Prüfung 1 / 2 am Dienst, Fortschritt und Zuständigkeit klären. |
| T−2d / T−1d | Warnung 1 / 2 persönlich zustellen, Bereitschaft und Vertretung einbeziehen. |
| T−18h / T−12h / T−6h | Drei selbständige Fehler: Bereitschaft, Betriebsleitung, letzte Sperr- und Wiederanlaufprüfung. |
| Ab T, einschließlich Gleichheit | Nur die betroffene TLS-Bindung sperren. Keine neuen oder wiederaufgenommenen Handshakes, kein Ausweichen auf ein Standardzertifikat. Andere Bindungen, DNS und Ersatzbeschaffung bleiben funktionsfähig. |

Eine Stufe je Generation und Bindung nur einmal logisch zählen, Zustellung quittieren, versäumte Stufen sofort als verspätet nachholen. Ab T zuerst sperren. Ein unabhängiger Guard überwacht; **der TLS-terminierende Pfad selbst** muss die Grenze auch ohne Agent oder Guard einhalten. Nur nach belegter neuer Auslieferung wieder öffnen. Für 160 h liegt T−10d vor `B`: Lücke ausweisen, sofort prüfen, keine Rückdatierung. V2 § 3.4 nennt für unter 30 Tage eine verkürzte Folge ab T−48h. Diese Abweichung ist nicht als Ersatz der obigen Vorgabe freigegeben; Kurzzeitprofile bleiben im Vorschlag außerhalb des Piloten.

## 5. Annahmen, Risiken und Abnahme

**Annahmen für die Prüfung:** Die Domaininhaber könnten eine eigene Zone delegieren und feste CNAME-Einträge setzen. Die Zielhosts könnten den Aussteller privat erreichen. Ein erstes Profil könnte mit einem Namen ohne Wildcard und dem Let’s-Encrypt-Profil `classic` auskommen. Keine dieser Annahmen ist als Freigabe belegt.

**Offen:** Rechtsträger, Eigenbetrieb oder Dienst für Dritte, Zuständigkeit in Österreich, Domainrechte, Validierungszone, zweite Ausfallumgebung, DNSSEC/DS, CAA, Ausstellerstandort und privater Netzweg. Zu entscheiden sind außerdem Testdomain, erstes Produktivprofil, CA-Konto, Behandlung laufender Sitzungen, Fristreserve, Wiederanlaufzeit, maximaler Datenverlust, Löschfristen, Bereitschaft und unabhängige Freigabe.

| Risiko | Geforderter Beleg vor Freigabe |
|---|---|
| Rechte reichen über das Profil hinaus, DNS-Sichten weichen ab | Falsche Identität oder zusätzlicher Name bleibt ohne Wirkung. Basisname und Wildcard teilen ggf. ein TXT-Ziel; parallele fremde Werte bleiben erhalten. Kein Bestätigen bei widersprüchlicher Delegation, DNSSEC-Fehler oder verzögerter Replikation. |
| Doppelauftrag, veralteter Zustand oder unbemerkter Ablauf | 100 gleiche Aufrufe ergeben einen Vorgang. Verlorene CA-Antwort, Absturz und alte Sicherung mit neuerem externem Richtlinienstand testen. Fristgrenzen vor, bei und nach T am echten TLS-Dienst messen, auch bei ausgefallenem Agenten. |
| Alarm oder Datenschutz versagt | Unabhängige DNS-/SNI-Proben, Timer, Uhr, Quoten, TXT-Reste, CT-Ausstellungen und Zustellung überwachen. Gleiche bereinigte Ereignisse in Datei und Syslog, ohne Namen, IPs, Schlüssel, TXT, CSR oder Rohdaten. Ausfall, Ersatzkanal, Löschung und Wiederherstellung belegen. |
| Ungeprüftes Paket oder vermeintliche Konformität | SemVer, Apache-2.0 und Fremdlizenzen, exakte Paket-Digests, signiertes Manifest, Herkunft, SBOM, VEX, Support und Offline-Updateprüfung belegen. `ppc-sealservice` nur für Hash-Nachweise außerhalb der Erneuerung; Siegel ersetzen weder Bewertung noch CE. |
| Falsche Rechtsrolle oder verpasste Frist | DSGVO/GDPR-Datenregister einschließlich öffentlicher Certificate Transparency (CT), NIS2/NISG-Einstufung besonders bei autoritativem DNS für Dritte, CRA-Rolle und Anhang III Klasse I Nr. 9 prüfen. Je Tatbestand Auslöser, Kenntniszeit, Zuständigkeit, Frist und Beleg getrennt führen. Bestehende Pflichten nicht bis zur Produktion vertagen. |

**Vorgeschlagene Reihenfolge, nichts davon hier freigegeben:** Isolierte Tests aller drei Verbraucher auf Debian 13 und Ubuntu 24.04 LTS → Härtung und Ausfallübungen → separat genehmigte Testdomain bei Let’s Encrypt Staging, öffentliche DNS-Sicht und mindestens ein vollständiger automatischer Erneuerungszyklus → unabhängige Abnahme exakt der geprüften Pakete und eigene Produktivfreigabe → ein Profil bei Let’s Encrypt Produktion. Erst nach geprüfter Auslieferung, Erneuerung, TXT-Bereinigung, Alarmierung und sicherem Rückfall über Ausweitung entscheiden. Fehlende Nachweise bedeuten Stopp.

## 6. Fragen an den Gegenleser

1. Welche Aussagen sind durch den Commit belegt, welche stammen nur aus dem Serverbefund, welche sind Zielvorgaben? Wo würde ein Leser Laborerfolg mit Produktivfähigkeit verwechseln?
2. Wer kontrolliert die tatsächliche DNS-Antwort, wer die ACME-Order und wer den privaten Schlüssel? Welche Folgen hätte ein Ausfall oder Administrationsfehler bei gemeinsamer bzw. getrennter Unterbringung? Reicht der vorgeschlagene Nachweis für die zweite DNS-Instanz?
3. Verfolge einen Auftrag bei geteilter Challenge-Adresse, verzögerter Replikation, verlorenem `newOrder`-Ergebnis und anschließendem Rechteentzug. Wann darf wieder geschrieben oder bereinigt werden? Was geschieht, wenn das Zertifikat vorliegt, die Bereinigung aber noch offen ist?
4. Rechne genau zehn Tage und eine Sekunde weniger durch. Prüfe dann einen Ausfall von T−19h bis T+1h, eine neue Datei bei unverändertem SNI und einen alten Timer nach erfolgreichem Wechsel. Wie wird die Sperre je Verbraucher messbar, auch bei Wiederaufnahme und bereits laufenden Sitzungen?
5. Welche Nachweise fehlen für die Grenzen zwischen DSGVO, NIS2 und CRA? Prüfe insbesondere Eigenbedarf gegenüber DNS für Dritte, CRA-Meldepflichten gegenüber allgemeiner Anwendbarkeit und den Unterschied zwischen technischer Versiegelung und rechtlicher Erklärung.
6. Welche kleinste Änderung am Konzept senkt das größte Betriebsrisiko? Welche konkrete Entscheidung muss Wolfgang vor einem externen Test treffen, und welcher Befund müsste den Piloten stoppen?

**Gewünschte Antwort:** Kurzes Urteil zur Planreife, danach höchstens fünf priorisierte Befunde. Je Befund: Fundstelle, belegte Tatsache oder Annahme, Auswirkung, kleinste Korrektur und messbares Abnahmekriterium. P0 = vor externem Test zu klären, P1 = vor Produktivpilot, P2 = vor Ausweitung. Schließe mit der wichtigsten offenen Entscheidung und einer begründeten Gegenposition. Keine Sicherheits- oder Konformitätsgarantie.

## 7. Fundstellen im Repository

Die folgenden Fundstellen beziehen sich auf [WPreier/secure-acme-dns, Commit `8a3c136a2766d86843b0ddf3d32814c99986f149`](https://github.com/WPreier/secure-acme-dns/tree/8a3c136a2766d86843b0ddf3d32814c99986f149), nicht auf einen beweglichen Branch. Für die Zielarchitektur hat v3 Vorrang. Ältere Texte erklären Entscheidungen und Konflikte, nicht den heutigen Softwareumfang.

| Pfad und Abschnitt | Wofür heranziehen |
|---|---|
| [README.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/README.md#L8-L25), [CHANGELOG.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/CHANGELOG.md#L13-L37), `LAB_VERSION`, `VERSION` | Labor, Planstand, historische Tag-Kollision. |
| [docs/06-labor-0.0.1.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/06-labor-0.0.1.md#L81-L250) §§ 3–6, [docs/07-installation-debian-13.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/07-installation-debian-13.md#L246-L443) §§ 6–9 | Manueller Ablauf, Grenzen, isolierte Unit-Vorlage. Anleitung ist kein Installationsprotokoll. |
| [schemas/profiles-config.schema.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/schemas/profiles-config.schema.json), [schemas/webhook-renew-request.schema.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/schemas/webhook-renew-request.schema.json) | Feste Pebble-Umgebung und vier zulässige Eingabefelder. |
| [tests/integration/lab_test.go](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/tests/integration/lab_test.go#L161-L234), `internal/consumer/real_test.go` | Umfang der Laborprüfungen, kein Nachweis eines Produktivlaufs. |
| [docs/05-implementierungsplan-v3.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/05-implementierungsplan-v3.md#L13-L88) §§ 0–5 | Maßgebliche Zielvorgaben zu DNS, CA, Identitäten, Aktivierung, CRA und Abnahme. |
| [docs/secure-acme-dns.plan.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/secure-acme-dns.plan.md#L179-L379) §§ 6–10, [docs/02-implementierungsplan-v2.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/02-implementierungsplan-v2.md#L206-L212) §§ 0, 3.4, [docs/04-zweitpruefung-plan.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/docs/04-zweitpruefung-plan.md) | ARI, Stufen, Kurzzeitkonflikt, Grenzen des Guard-Timers, Rechtsquellen und Freigaberegeln. |
| [SECURITY.md](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/SECURITY.md), [sbom/openvex-0.2.json](https://github.com/WPreier/secure-acme-dns/blob/8a3c136a2766d86843b0ddf3d32814c99986f149/sbom/openvex-0.2.json), `schemas/cra-status.schema.json`, `LICENSE`, `NOTICE` | Meldeweg, fehlender Rückrollschutz, Grenzen der Selbstauskunft und Lizenzbelege. |
