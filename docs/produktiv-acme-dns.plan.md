---
name: "secure-acme-dns – Produktivkonzept für acme-dns.wmd.at"
overview: "Vom isolierten Pebble-Labor zu einem autoritativen DNS-01-Dienst für Let’s Encrypt. Der private Zertifikatsschlüssel bleibt am Zielhost. Erst nach unabhängiger Prüfung, getrennt genehmigtem Staging und eigener Produktivfreigabe darf ein einziges Profil in den Pilotbetrieb."
todos:
  - id: verantwortung
    content: "Betreiber, Rechtsrollen, Zuständigkeiten, Vertretung und vertrauliche Meldewege schriftlich klären."
    status: pending
  - id: profil
    content: "Testdomain und erstes Produktivprofil getrennt festlegen; Domainrechte, Zielhost, Dienst, Namen und Schlüsselregeln belegen."
    status: pending
  - id: dns
    content: "Delegation ohne DS, signierten Snapshot-Push zu NS1 und NS2, unabhängige Ausfallumgebung, CAA und externe DNS-Sicht nachweisen."
    status: pending
  - id: auftrag
    content: "Getrennte Identitäten, lokalen Webhook, dauerhafte Aufträge und gezielte TXT-Bereinigung im isolierten Test nachweisen."
    status: pending
  - id: erneuerung
    content: "Erneuerung und Ablaufstufen für classic, Guard-Sperre mit Generationsvergleich, Graceful Drain und externe Kontrolle abnehmen."
    status: pending
  - id: betrieb
    content: "Überwachung, beide Logwege, Bereitschaft, Schlüsselentzug und Wiederherstellung samt Ausfallreserve erproben."
    status: pending
  - id: lieferung
    content: "Testmatrix, signierte Pakete, Lizenzen und die für die belegten Rollen erforderlichen Nachweise unabhängig prüfen lassen."
    status: pending
  - id: staging
    content: "Nur nach gesonderter Zustimmung einen vollständigen Erneuerungszyklus bei Let’s Encrypt Staging auf einer eigenen Testdomain belegen."
    status: pending
  - id: pilot
    content: "Erst nach eigenständiger Produktivfreigabe ein Profil erproben; vor jeder Ausweitung Erfolg und Rückfall erneut beurteilen."
    status: pending
---

# secure-acme-dns: Was Produktivbetrieb auf acme-dns.wmd.at bedeutet

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Produktivkonzept für Wolfgang Preier · 19.12.2026, Wien (MEZ) · [Dokumentation 0.0.9](../VERSION).** Die Pilotvorgaben in diesem Konzept und im [eigenständigen Prüfbriefing](pruefbriefing-produktiv.md) sind keine Freigabe für Umsetzung, Installation, DNS-Änderungen, CA-Nutzung, Software-Release oder Betrieb.

> **Sofortige Vorabaufgabe – NISG 2026, unabhängig vom Piloten:** Projektleitung und Rechtsprüfung müssen jetzt den Rechtsträger, seine Niederlassung und bereits erbrachte Dienste klären, insbesondere autoritatives DNS für Dritte. Bei ursprünglicher österreichischer Registrierungspflicht ist laut [Bundesamt für Cybersicherheit](https://www.bundesamt-cybersicherheit.gv.at/303/registrierung.html) der **4. Jänner 2027 (04.01.2027)** der späteste Termin. Verantwortliche und Vertretung benennen, fristgerechte Registrierung belegen oder die abweichende Einstufung begründen. Weder Betroffenheit noch Erledigung sind belegt. Nicht auf Staging oder eine Softwarefreigabe warten.

**Ziel:** `acme-dns.wmd.at` beantwortet öffentliche DNS-Anfragen für eine eng begrenzte Validierungszone. Ein getrennter, privat erreichbarer Aussteller organisiert die Aufträge bei **Let’s Encrypt**. Der jeweilige Webdienst behält seinen privaten Schlüssel. Die Aktivierung ist erst mit der tatsächlichen Auslieferung belegt. TXT-Bereinigung und Überwachung der nächsten Erneuerung sind getrennt nachzuweisen.

## 1. Was heute belegt ist

| Quelle | Stand und Grenze |
|---|---|
| Mitgeteilter Befund der abgeschlossenen Serverprüfung | Auf `acme-dns.wmd.at` (`185.44.54.102`) wurde nur Labor **0.0.2** unter `/opt/secure-acme-lab/0.0.2` installiert und geprüft. `secure-acme-lab@nginx.service`, `secure-acme-lab@apache.service` und `secure-acme-lab@sedat.service` waren danach `inactive`. Bei der Prüfung lauschte der Host nur auf **Port 22**. Momentaufnahme, keine neue Serverabfrage. |
| [Laborbasis `8a3c136` vor den Dokumentationspatches](https://github.com/WPreier/secure-acme-dns/tree/8a3c136a2766d86843b0ddf3d32814c99986f149) | Dort: `LAB_VERSION` = `0.0.2` (unveröffentlicht), `VERSION` = `0.0.7`. [Dokumentation 0.0.8](https://github.com/WPreier/secure-acme-dns/commit/e3f404debb5729161a9524afc721b455f0b743ba) und der Dokumentationsstand `0.0.9` auf `main` ändern die Laborsoftware nicht. Der Tag `v0.0.2` gehört zur früheren Planung. |
| Laborgrenze | Lokale Test-CA **Pebble**, synthetische `.lab.test`-Namen, Loopback, gemeinsame Labor-UID, ein Profil pro Versuch. Erstausstellung, manuell angestoßene Erneuerung, DNS-Bereinigung, TLS-Prüfung und Rückfall sind Laborfälle. Weder öffentliche Delegation noch automatische Erneuerung, harte Ablaufsperre, sicherer Restore oder Let’s Encrypt sind so nachgewiesen. |

**Die Labor-Units sind kein Produktivdienst.** Sie bleiben getrennt. Keine Übernahme von Laborwurzel, Schlüsseln, Profilen, Zustandsdateien oder Ports. Das Labor lässt sich nicht durch Umschalten einer CA-Adresse produktiv machen.

Grundlage ist [Plan v3, §§ 0–5](05-implementierungsplan-v3.md) mit eigenem DNS-Server, ergänzt durch die [Betriebsregeln des Ausgangsplans, §§ 6–10](secure-acme-dns.plan.md). **Für den ersten Piloten hat dieses Konzept Vorrang**, insbesondere bei Ablaufsperre (§ 4) und rollenabhängigen Freigabekriterien (§ 6).

## 2. Wer darf was?

| Rolle im Zielbild | Aufgaben und Grenzen |
|---|---|
| Öffentlicher DNS-Dienst auf `acme-dns.wmd.at` (NS1) | Eigener autoritativer Responder (Modus A) für die delegierte Validierungszone. Für diesen Dienst später **UDP und TCP 53** öffentlich, keine Rekursion, Registrierung, öffentliche Update-API oder CA-Verwaltung. Getrennter Dienstbenutzer, nur lesender Zugriff auf die geprüfte, atomar übernommene Zonenansicht. Keine ACME-Konto- oder TLS-Endschlüssel, keine Schreibrechte am Auftragsbestand. |
| Zweiter autoritativer Nameserver (NS2) | Gleiche Rechte und derselbe signierte Snapshot vom Aussteller wie bei NS1, aber unabhängige Ausfallumgebung. Keine zweite Schreibinstanz. Ein zweiter Name für dieselbe Maschine genügt nicht. |
| Interner Aussteller | Ein aktiver Schreiber je Vertrauensbereich. Getrennte Verwaltung, eigener Zustand, Konto und Rechte je Umgebung. Nur private Verbindungen bekannter Agenten; zur CA ausgehend HTTPS. Keine Administration der Hauptzone. Empfohlen ist ein separates System; gemeinsamer Host würde denselben Administrator und Ausfallbereich bedeuten. Platzierung und privater Netzweg sind offen. |
| Zielhost mit nginx, Apache oder SeDat | Lokaler Agent, geschützter Unix-Socket, dauerhafter Zeitgeber und unabhängige Ablaufkontrolle. Verbindung nur vom Agenten zum Aussteller. Das Schlüsselpaar entsteht lokal. **Der private TLS-Endschlüssel verlässt den Zielhost nie**, auch nicht für zentrale Sicherungen. Keine DNS-Zugangsdaten und kein ACME-Kontoschlüssel am Zielhost. |

Der Servername ist weder die Freigabe einer Zone noch ein Auftrag für ein Zertifikat dieses Namens. DNS-01 erfordert keinen öffentlichen HTTP-Webhook. Eine Registrierungs- oder Update-Schnittstelle für fremde `acme-dns`-Clients, allgemeine DNS-Verwaltung, andere CAs, EAB, ein zweites DNS-Verfahren per RFC 2136/TSIG und künftige Zertifikatsformate gehören nicht zum ersten Piloten.

## 3. Vom Auftrag bis zum geprüften Dienst

1. **Freigabe vorab.** Je Profil Eigentümer, Host, Dienstkonto, Dienst, Listener, TLS-Servername (SNI), exakte Zertifikatsnamen (SAN), Wildcard-Recht, Challenge-Ziel, Konto, Umgebung, Quoten und Richtlinienversion erfassen. Änderungen mit den tatsächlich wirksamen Rechten vergleichen. Im Piloten nur Let’s-Encrypt-Profil `classic` mit mindestens 30 Tagen Laufzeit. Vorschlag für den ersten Namen: ein öffentlicher Name ohne Wildcard. Keine vertraulichen Namen: öffentliche Zertifikatsprotokolle (Certificate Transparency, CT) sind nicht lokal löschbar.
2. **Lokal anfordern.** Nur berechtigte Dienste oder der Zeitgeber über den Unix-Socket (`0660`, Linux-Peer-UID). `POST /v1/renew` akzeptiert genau `protocol_version`, `profile_id`, `order_id` und `requested_at`. Striktes JSON-Schema (Draft 2020-12), ein Objekt, maximal 4 KiB, UUIDv4, synchronisierte Zeit ±90 s. Keine doppelten, unbekannten oder falsch typisierten Felder, keine freien Namen, TXT-Werte, Befehle oder `force_reason`. Status nur für aktuell Berechtigte.
3. **Schlüssel und Auftrag binden.** Regulärer Schlüsselwechsel am Zielhost im Erneuerungsfenster ist erlaubt; für sensible Profile kann eine unabhängige Schlüsselfreigabe verlangt werden. Der Agent sendet den signierten Zertifikatsantrag (CSR) mit Auftragsbezug über gegenseitig authentisiertes TLS 1.3 (mTLS). Die Verwaltungsidentitäten müssen unabhängig vom Webzertifikat erneuerbar und sperrbar sein. Der Aussteller prüft Identität, CSR-Signatur, Schlüsselregel, SAN-Menge und Profil. Wer Root-Rechte am Zielhost hat, kann dessen eigene Schlüssel verwenden.
4. **Dauerhaft annehmen.** `202` heißt beim Aussteller gespeichert, nicht ausgestellt. Gleiche autorisierte ID und gleicher Inhalt im Zeitfenster ergeben denselben Vorgang; anderer Inhalt wird abgelehnt. Pro Profil höchstens eine aktive Bestellung. Absicht vor jeder Außenwirkung sichern, danach Ergebnis und Referenz. Die unten beschriebenen Sperren gelten auch nach einem Neustart.
5. **DNS-01 nachweisen.** Nur fest freigegebene Let’s-Encrypt-Verzeichnisse, getrennte Konten, Schlüssel und Vertrauensspeicher für Staging und Produktion. Kein automatischer Wechsel. Vor Bestellung das gewählte CA-Profil und die wirksamen Ausstellerrechte (CAA) am Zertifikatsnamen einschließlich Vererbung, Alias und Wildcard prüfen. Der Aussteller leitet den TXT-Wert aus seiner eigenen ACME-Order ab. Bei schon gültiger passender Autorisierung ist kein neuer TXT nötig.
6. **Sofort ausliefern und aktivieren.** Mit exakt dem gebundenen CSR finalisieren. Bei fortbestehender Berechtigung das gültige Zertifikat sofort zum Zielhost liefern, ohne auf die TXT-Bereinigung zu warten. Vor Aktivierung prüft der Host Kette, Gültigkeit, Serververwendung, SANs und Schlüsselzuordnung. nginx und Apache: Konfiguration prüfen, Generation atomar wechseln und nur den zugeordneten Dienst neu laden. SeDat: wegen Landlock bestehende Datei-Inodes erhalten, zusammengehöriges Paar sichern, synchronisieren, validieren, neu laden und Bereitschaft prüfen. Teilwechsel nach Absturz sicher erkennen und zurücknehmen.
7. **Auslieferung bestätigen.** Ein frischer TLS-Handshake mit dem richtigen SNI muss die erwartete Generation und Kette zeigen. Bei Fehler nur auf eine gültige, nicht widerrufene und nicht kompromittierte Generation zurückfallen und erneut messen. Sonst bleibt die betroffene Bindung gesperrt. Eine neue Datei, ein Reload oder eine CA-Antwort allein beweist keine Aktivierung.

### Zustandsautomat: Bestellung, Rechte und Bereinigung

| Fall | Zulässiger Übergang |
|---|---|
| Antwortverlust mit bekannter Order-URL | Nur diese Order unter dem gebundenen Konto abgleichen und bei eindeutiger Zuordnung fortsetzen. Kein neues `newOrder`. |
| `outcome_unknown` ohne Order-URL | **Profil dauerhaft für Neubestellungen sperren und alarmieren.** Auch neue IDs, Timer oder ein Neustart umgehen die Sperre nicht. Ein berechtigter Operator prüft Auftrags- und Kontostand, Rate-Limits einschließlich Wartefristen und CT auf mögliche Ausstellung. Ein leerer CT-Befund beweist nicht, dass keine Order besteht. |
| Operator-Entsperrung | Eine eindeutig rekonstruierte Order zuordnen oder nach belegter Klärung den Altvorgang abschließen. Prüfergebnis, Begründung und Zeitpunkt geschützt festhalten; der Operator muss die Entsperrung ausdrücklich quittieren. Bei Zweifel bleibt das Profil gesperrt. Die Quittung löst keine Bestellung aus: Rechte, Fälligkeit und Quoten neu prüfen. |
| Rechteentzug | Aktuelle Rechte vor Bestellung, neuer TXT-Veröffentlichung, Challenge-Bestätigung bei der CA, Finalisierung und Zertifikatsausgabe prüfen. Entzug sperrt alle diese Schritte, auch beim laufenden Auftrag. Lesen zum Abgleich und eng begrenztes Aufräumen durch den Aussteller bleiben möglich. |
| `cleanup_pending` | Eigener dauerhafter, alarmierter Bereinigungszustand mit Verantwortlichem, nächstem Versuch und Abschlussbeleg. Er kann neben `activated` bestehen und blockiert weder Ausgabe noch Aktivierung. Erst schließen, wenn das Entfernen auf beiden Nameservern belegt ist. |

Änderungen je tatsächlichem TXT-Ziel serialisieren. Nach Abschluss oder Abbruch darf der Aussteller **auch nach Rechteentzug nur den nachweislich eigenen Wert nach letzter Referenz entfernen**. Fremde und vorgefundene identische Werte bleiben erhalten; nie den ganzen Satz löschen. Bei unklarem Besitz nicht löschen. TTL löscht keinen Eintrag. Vor Wiedervergabe Verweise und Cache-Fristen prüfen.

### Wie der öffentliche DNS-Nachweis funktioniert

**Delegation und DNSSEC.** Die Elternzone delegiert die eigene Validierungszone per NS an NS1 und NS2. **Im Piloten bleibt die Validierungszone unsigniert, ohne DS-Eintrag in der Elternzone.** Kein dynamisches DNSSEC im eigenen Go-Responder. Die Signatur des internen Snapshots schützt nicht die öffentliche DNS-Antwort. Für die Delegation ist `insecure` zu erwarten, nicht `bogus`. Ein unerwarteter DS, ein Validierungsfehler in der übrigen Kette oder `SERVFAIL` stoppt die Bestätigung.

Die Domaininhaber setzen je genehmigtem Challenge-Namen einen festen CNAME, etwa `_acme-challenge.web.example.org.` → `p1.validierung.example.net.` (nur Beispiel). Nur am Ziel steht der vorübergehende TXT-Wert. Keine freie Zielsuche, keine pauschalen Suffixrechte. Basisname und Wildcard können dasselbe Ziel teilen; die Wildcard braucht trotzdem eine eigene Berechtigung.

**Replikation und Freigabe einer Challenge:**

1. **Signierter Snapshot-Push per mTLS.** Für jede Änderung, auch das Entfernen, erhöht der Aussteller die Zonen-Serial (SOA), signiert Zone, Serial und Inhalt als Einheit und sendet denselben Snapshot privat an NS1 und NS2. Getrennte Empfänger prüfen Absender, Signatur, Zone und Versionsfolge, verwerfen Rückschritte und übernehmen atomar. Sie quittieren die aktive Serial und den Inhalts-Hash. Die öffentlichen Responder lesen nur.
2. **Zeitgrenze.** Vom Push bis zur letzten Übernahme darf höchstens das je Zone vorab gemessene und festgelegte Replikationsbudget vergehen. Für eine Challenge gilt die kürzere Grenze aus diesem Budget und der verbleibenden Autorisierungsfrist abzüglich Cache- und Prüfreserve. Ohne positives Zeitbudget keine Veröffentlichung.
3. **Externe Sicht.** Als Beleg zählen ausschließlich zwei voneinander unabhängige validierende Resolver **außerhalb des eigenen Netzes**. Beide müssen die vorgesehene CNAME-Kette und den erwarteten TXT liefern. Interne Resolver und die direkten autoritativen Prüfungen ersetzen diesen Beleg nicht. Delegation, Adressen, Glue sowie positive und negative Cache-Fristen einbeziehen. Bei Widerspruch oder zu kurzer Restfrist nicht bestätigen.
4. **Gleichlauf unmittelbar vor CA-Bestätigung.** Maximaler Drift: **0 Serial-Schritte**. Sollstand, Quittungen und beide direkt abgefragten SOA-Serials müssen übereinstimmen, beide Server den erwarteten TXT liefern. Fehlt NS2 oder NS1, weichen Serials oder Inhalte ab oder ist das Zeitbudget überschritten: **abbrechen, alarmieren, keine CA-Bestätigung**. Die Antwort eines Servers allein genügt nie. Let’s Encrypt prüft selbst.

Für die Abnahme muss der Responder „Name fehlt“ (NXDOMAIN) von „Name vorhanden, Typ fehlt“ (NODATA) mit korrekter SOA-Antwort unterscheiden. NS-Antworten, EDNS, begrenzte Antwortgrößen und -raten sowie den Wechsel von UDP auf TCP prüfen.

## 4. Zwei getrennte Uhren: erneuern und Ablauf überwachen

**Erneuerung.** Aus dem geprüften Endzertifikat lesen: `B = notBefore`, `T = notAfter`, `L = T − B`. Weder Installationsdatum noch eine angenommene 90-Tage-Laufzeit verwenden. Der Aussteller plant, der Zielhost stößt fällige Aufträge automatisch an.

- ACME Renewal Information (**ARI**, RFC 9773) ab Ausstellung nutzen. Zufälligen Zeitpunkt im gültigen `suggestedWindow`, Fenster, nächste Abfrage und Versuche dauerhaft speichern. Bei Neustart nicht neu auslosen. `Retry-After` steuert die nächste ARI-Abfrage, nicht die Bestellung. Lokaler Abfrageabstand laut Ausgangsplan: 1 min bis 12 h, bei fehlender oder unbrauchbarer Angabe 6 h. Vorgezogene Notfallfenster sofort beachten, verpasste Fälligkeit nachholen.
- Ohne nutzbares ARI-Fenster `L` in Sekunden rechnen und den Abstand zu `B` **auf ganze Sekunden abrunden**: `B + ⌊2L/3⌋`, bei `L < 10 Tagen` stattdessen `B + ⌊L/2⌋`. Spätestens `T − Betriebsreserve` fällig. Die Reserve muss Ausfall, DNS, Wiederholungen, Aktivierung und Rückfall abdecken. Bei gefährdeter Reserve sofort alarmieren. Ein Abruffehler verschiebt einen früheren Notfalltermin nicht nach hinten.
- Rechenproben ohne ARI bei ausreichender Reserve, jeweils ab `B`: **90 Tage → 60 Tage**, **64 Tage → 42 Tage 16 h**, **45 Tage → 30 Tage**, **30 Tage → 20 Tage**. Außerhalb des Piloten: genau **10 Tage → 576 000 s** (zwei Drittel), **10 Tage minus 1 s → 431 999 s** (abgerundete Hälfte), **160 h → 80 h**.
- `replaces` nur für einen eindeutigen Vorgänger bei ARI-Unterstützung. Bei `alreadyReplaced` ursprüngliche Order und Lieferung abgleichen. CA-Fristen, Quoten je Konto, Domain und Namenssatz sowie Wartezeiten bei Fehlern einhalten; begrenzte Wiederholungen mit zunehmenden Pausen. Erneuerungen vor Erstausstellungen. Nach Ablauf weiter Ersatz beschaffen, ohne ARI für die abgelaufene Generation.

**Ablauf.** Maßgeblich ist `T` des **tatsächlich ausgelieferten** Zertifikats je Host, Profil, Dienst, Listener und SNI. Die feste Leiter ab T−10d und T−5d gilt im Piloten nur für **Let’s Encrypt `classic` mit `L ≥ 30 Tage`**. Es zählt die gesamte Laufzeit, nicht die Restlaufzeit. Das sind lokale Betreiberregeln, keine CA-Vorgaben und keine zusätzlichen Bestelltermine.

**Unter 30 Tagen kein Pilot**, auch wenn das Profil `classic` heißt. Die Kurzzeitklasse bleibt bis zu einer eigenen Entscheidung ausgeschlossen. Bei 160 h läge T−10d vor `B`. Die verkürzte Leiter aus [v2 § 3.4](02-implementierungsplan-v2.md) wird nicht übernommen. Die Zehn-Tage-Grenze der Erneuerungsrechnung ändert daran nichts.

| Spätestens | Stufe | Solange kein Ersatz am Dienst bestätigt ist |
|---|---|---|
| T−10d | Prüfung 1 | TLS messen, Frist, Erneuerungstermin und Auftrag abgleichen. |
| T−5d | Prüfung 2 | Erneut messen, Ursache, Reserve und Zuständigkeit klären. |
| T−2d | Warnung 1 | Zuständige Person direkt informieren. |
| T−1d | Warnung 2 | Bereitschaft und Vertretung hinzuziehen, Übernahme bestätigen lassen. |
| T−18h | Fehler 1 | Bereitschaft unmittelbar alarmieren und Quittung verfolgen. |
| T−12h | Fehler 2 | Betriebsleitung einschalten und Wiederherstellung prüfen. |
| T−6h | Fehler 3 | Letzte Prüfung des Sperr- und Wiederanlaufwegs. |
| **ab T** | **Sperre** | Nur die betroffene Bindung aus der Bereitschaft nehmen, Wirkung unabhängig prüfen und kritisch melden. |

Ein Tag dauert 24 Stunden. Intern absolute Zeitpunkte verwenden, Anzeige in Wien (MEZ/MESZ mit Offset). Bei widersprüchlichen Messungen die früheste mögliche Frist sichern und sofort klären. Je Generation, Bindung und Stufe genau ein logisches Ereignis mit stabiler ID und nachverfolgter Zustellung. Quittung ersetzt keine spätere Stufe. Nach Neustart oder Uhrsprung Versäumtes mit Soll- und Istzeit sofort nachholen; ab T hat die Sperrprüfung Vorrang. Keine Entsperrung durch Zurückstellen der Uhr oder erneutes Laden derselben Datei.

### Harte Ablaufsperre im Piloten: Guard plus externe Überwachung

**Ein Durchsetzungsweg für alle drei Verbraucher.** Abweichend von v3 § 3 setzt der vom Agenten unabhängige lokale `secure-acme-guard` die Sperre durch. Jede Pilotbindung braucht einen eigenen TCP-Eingang (exklusive Adresse-Port-Kombination ohne Ausweichpfad). Der Guard sperrt dort per lokaler Eingangsregel neue Verbindungen. Vorlauf für Aufwachen, Messung, Schaltung und die begrenzte Dauer schon begonnener Handshakes einplanen und messen. Ziel: Ab `jetzt ≥ T` ohne bestätigten Ersatz weder neue noch wiederaufgenommene TLS-Sitzungen, auch nicht mit Standardzertifikat. Eine Meldung „nicht bereit“ allein genügt nicht.

1. **Compare-and-Swap vor jeder Sperre, auch beim Nachholen:** Der Timer enthält Bindung, `T` und SHA-256-Fingerabdruck des Endzertifikats der Zielgeneration. Der Guard ermittelt den **live ausgelieferten Fingerabdruck** per frischem vollständigem Handshake mit korrektem SNI am tatsächlichen Listener. Nur wenn er noch dem fälligen Ziel entspricht, setzt der Guard die Eingangsregel. Messung, Vergleich und Schaltung erfolgen unter demselben exklusiven Lock wie Aktivierung und Rückfall. Ein Vergleich mit Datei oder Cache reicht nicht.
2. **Verspäteter Timer:** Bei anderer Generation keine Sperre durch den alten Timer. Den Live-Stand prüfen und dessen Frist neu bewerten. Bei fehlendem oder widersprüchlichem Beleg sofort kritisch alarmieren und den Abgleich wiederholen. Eine unbekannte Generation zählt nicht als bestätigter Ersatz.
3. **Graceful Drain:** Bereits aufgebaute TLS-Sitzungen dürfen regulär auslaufen. Wiederaufnahme ist ein neuer Handshake und bleibt gesperrt. **Hard Close** bestehender Sitzungen ist nur eine spätere Option. Andere Bindungen, DNS, Erneuerung und Wiederherstellung bleiben verfügbar. Kein automatischer Widerruf.
4. **Externe Kontrolle und Rückkehr:** Von außerhalb des Zielhosts Guard-Lebenszeichen und SNI-Auslieferung überwachen, Sperrwirkung einschließlich Wiederaufnahme prüfen. Ausfall oder Weiterlieferung sofort an die Bereitschaft melden. Erst nach isolierter SNI-Prüfung einer gültigen neuen Generation wieder öffnen und extern nachprüfen.

**Restrisiko:** Ohne laufenden Guard können nginx, Apache und SeDat abgelaufene Zertifikate weiter ausliefern. Auch eine verspätete oder fehlgeschlagene Schaltung kann die Frist verletzen. Die externe Überwachung erkennt und meldet das, erzwingt die Sperre aber nicht. Der Pilot setzt keine eingebaute Ablaufprüfung der TLS-Verbraucher voraus. Ohne nachgewiesene Isolation, Ausfallübung und ausdrückliche Risikoentscheidung keine Freigabe.

## 5. Betrieb, Fehler und Nachweise

- **Unabhängige Überwachung:** Externe DNS- und SNI-Proben, tatsächliche Restlaufzeit, Timer und Lebenszeichen, Uhr, Zustellung, Quoten, Rückstau, TXT-Reste, mTLS-Ablauf, CT-Auffälligkeiten, Speicher und Logverlust überwachen. Fehlende Messung ist ein Fehler. Bei dringender Störung sofort persönlich alarmieren, ohne Quittung über einen unabhängigen Ersatzkanal eskalieren.
- **Datei und Syslog:** Vorgesehen sind `/var/log/secure-acme-dns/events.log` und lokales Syslog mit demselben bereinigten Ereignis. Nur Zeit mit Offset, Schwere, feste Codes, zufällige Referenz, Dauer und Zähler. Keine Namen, IPs, Kontaktangaben, Schlüssel, Token, TXT, CSR, Zertifikate, URLs, Rohantworten oder Nutzdaten, auch nicht in Journal, Metriken und Supportpaketen. Datei höchstens `0640`, Zugriffsprüfung, Größenlimit, Rotation und geprüfte Löschung einschließlich Sicherungen. Syslog-Ausfall begrenzt puffern und unabhängig melden. Ohne dauerhafte Auftrags- oder Auditablage keine neuen externen Schreibvorgänge.
- **Zuordnungsregister:** Nur ein von den Betriebslogs getrenntes, zugriffsgeschütztes Register darf eine opake Referenz für Berechtigte zum Vorgang auflösen. Leserechte am Log genügen dafür nicht. Zweck, Zugriffsnachweis und Löschfrist separat regeln. Keine Rückübernahme aufgelöster Daten in Logs, auch nicht über Syslog-Metadaten.
- **Wiederanlauf:** Konsistente verschlüsselte Sicherungen der benötigten Zustände und Kontodaten. Früheren Schreiber ausschließen. Richtlinienstand (`policy_epoch`) und Entzüge gegen einen unabhängigen aktuellen Nachweis prüfen, danach mit CA, DNS und Zielhosts abgleichen. Ohne Beleg keine Schreibfreigabe. Bei Verdacht Bereich isolieren, Belege sichern, Rechte sperren, Schlüsselwechsel und gegebenenfalls Widerruf veranlassen. Neuausstellung ersetzt keinen Widerruf.
- **Änderungen:** Let’s-Encrypt-Profile, Fristen, Limits und Ketten sowie Standards, Distributionen, Verbraucher und Abhängigkeiten täglich und vor Freigaben beobachten. Änderungen einem Verantwortlichen mit Vertretung, Quittung, Prüftermin und Regressionstest zuordnen. Ausfall der Quellenkontrolle gesondert melden. Fehlende Pflichtnachweise sperren die nächste Freigabe, nicht die laufende Ablaufkontrolle.

### Rechtliche Prüfpunkte, keine Konformitätszusage

Betreiber, Hersteller und Vertrieb getrennt einordnen. Österreich ist zu prüfen, nicht aus dem Hostnamen ableitbar. **Schon bestehende Pflichten jetzt beurteilen**, nicht erst beim Piloten. Fristen unten sind Prüfhilfen aus dem Planstand; Zuständigkeit, aktuelle Rechtslage und Meldewege fachlich bestätigen.

| Bereich | Vorzulegende Belege |
|---|---|
| DSGVO / GDPR | Datenregister für Inventar, DNS, CA/CT, Logs, Alarmwege und Sicherungen: Zweck, Rechtsgrundlage, Empfänger, Rollen, Drittlandbezug, Zugriff, Löschfristen und Löschtest. Datenschutzverletzungen dokumentieren; bei Meldepflicht unverzüglich, möglichst binnen 72 h ab Bekanntwerden an die Aufsicht, bei hohem Risiko auch Betroffeneninformation prüfen. |
| NIS2 / österreichisches NISG 2026 | Einstufung und Registrierung sind die **sofortige Vorabaufgabe** oben. Autoritatives DNS für Dritte kann unabhängig von der Größe relevant sein. Leitung, Risikomaßnahmen, Lieferkette, Wiederanlauf und Übungen dokumentieren. Bei erheblichem Vorfall zuständiges CSIRT und Fristen prüfen: grundsätzlich 24 h Frühwarnung, 72 h Meldung ab Kenntnis, Abschluss binnen eines Monats nach Meldung; Sonderfälle gesondert behandeln. |
| Cyber Resilience Act (CRA) | Eigengebrauch, nichtgeschäftliche freie Software, Hersteller und Open-Source-Verwalter unterscheiden. Bei Herstellerrolle Zertifikatserneuerung als Kernfunktion gegen Anhang III Klasse I Nr. 9 und Bewertungsweg nach Art. 32 prüfen. Risikobeurteilung, Anforderungen (Anhang I), Nutzerhinweise (II), technische Akte (VII), Schwachstellenbehandlung, Supportende und sichere Updates belegen. EU-Erklärung (V) und CE erst bei entsprechender Anwendbarkeit und abgeschlossener Bewertung. |

**CRA-Meldeweg:** Art. 14 für erfasste Hersteller seit 11.09.2026 gesondert von der allgemeinen Anwendung ab 11.12.2027 prüfen. Bei aktiver Ausnutzung oder schwerwiegendem Produktsicherheitsvorfall über ENISA-SRP: unverzüglich, spätestens 24 h / 72 h ab Kenntnis; Abschluss bei Schwachstelle binnen 14 Tagen ab verfügbarer Abhilfe oder Minderung, bei schwerem Vorfall binnen eines Monats nach Hauptmeldung. Nutzerinformation, Vertretung und parallele Meldepflichten üben. Keine Meldung ersetzt automatisch eine andere.

**Nachweisregister:** Je Anforderung Verantwortlicher und Vertretung, Quelle, Test, Datum, Ergebnis, Version, Prüfsumme, Abweichung, Entscheidung und nächste Prüfung. Außerhalb des betroffenen Hosts gegen Änderung schützen. Rechtsquellen aus dem Planstand: [DSGVO](https://eur-lex.europa.eu/eli/reg/2016/679/oj/deu), [NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/deu), [NISG 2026](https://www.ris.bka.gv.at/Dokumente/BgblAuth/BGBLA_2025_I_94/BGBLA_2025_I_94.html), [CRA](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/deu).

## 6. Was vor der Freigabe bestehen muss

Die Versionsangaben aus v3 sind **Zielmarken**, keine erreichten Releases. Jede Stufe braucht einen Nachweis für den konkreten Kandidaten. Ein geändertes Paket erbt keinen früheren Staging-Nachweis. Die folgenden Prüfschritte sind Anforderungen an einen künftigen Produktivkandidaten.

| Stufe | Bestehenskriterien |
|---|---|
| Laborziel `v0.1.0` | Auf separat gebooteten Debian-13- und Ubuntu-24.04-LTS-Systemen alle drei Verbraucher mit Pebble und synthetischen Zonen prüfen: Ausstellung, neuer Schlüssel, Erneuerung, TXT-Bereinigung, SNI und Rückfall. Falsche UID, Identität, CSR, JSON oder Umgebung bleiben ohne Wirkung. Bei Rechteentzug nur belegte eigene TXT-Reste entfernen. |
| Härtung `v0.2.0` | 100 identische Aufrufe ergeben einen Vorgang. Profilblockade und quittierte Entsperrung nach Antwortverlust, parallele TXT-Werte und Aktivierung trotz `cleanup_pending` prüfen. Bei falschem DS, ungültiger Signatur, Serial-Drift oder NS2-Ausfall keine CA-Bestätigung. Cache-Verzögerung, CA-Ausfall, Quoten, Last, volle Platte, Absturz, alte Sicherung und zweiten Schreiber nachstellen. |
| Zeit und Betrieb vor externen Tests | ARI-Ausfall, geändertes Fenster, Laufzeitgrenzen, Neustart und Uhrsprung nachstellen. Jede Stufe eine Sekunde davor, genau darauf und danach prüfen. Ausfall von T−19h bis T+1h: zuerst Live-Vergleich und ggf. Sperre, dann alle drei Fehler nachholen. Agenten- und Guard-Ausfall getrennt testen. Alter Timer darf Ersatz nie sperren. Wiederaufnahme, Drain, falschen Reload, andere Bindungen, Rückkehr, externe Alarmierung, Log- und Registertrennung, Löschung, Restore und Widerruf belegen. |
| Separat genehmigtes Staging `v0.3.0` | Nur auf ausdrücklich delegierter Testdomain, mit eigenem Konto und Testvertrauen: öffentliche DNS-Sicht aus mehreren Netzen, CAA und mindestens ein vollständiger automatischer Erneuerungszyklus bei **Let’s Encrypt Staging**. Staging-Vertrauen gelangt nie in Produktion. Bei Fehler anhalten. |
| Gesonderter Produktiventscheid `v1.0.0` | Unabhängige Prüfung von Paketen, Rechten, Betriebshandbuch, Notfallwegen, Rechtsrolle und Nachweisen. Erst nach ausdrücklicher Freigabe **ein** Profil bei **Let’s Encrypt Produktion**. Vor Ausweitung Ausstellung, Erneuerung, ausgelieferte Kette, Bereinigung, Alarmierung und Rückfall belegen und neu entscheiden. |

**Lieferung:** SemVer 2.0.0 für Webhook, CLI, Schemas, Paketpfade und zugesagte Ereignisse. Vor 1.0: kompatible Korrektur = Patch, Erweiterung oder Bruch = Minor mit Migrations- und Rückfallhinweis bei Bruch. Ab 1.0: Bruch = Major, kompatible Funktion = Minor, Korrektur = Patch. Keine Versions- oder Tag-Wiederverwendung. Eigene Software und Dokumentation: **Apache-2.0**. `LICENSE`, `NOTICE`, SPDX-Zuordnungen und Fremdlizenzen gegen die tatsächlich gelieferten Komponenten prüfen.

**Prüfkette:** Reproduzierbare, signierte `.deb`-Pakete; dieselben Bytes bei Installation, Upgrade, Rückfall und Entfernung prüfen. Commit, SHA-256, signiertes Manifest, Herkunft (SLSA), CycloneDX-Stückliste (SBOM) und OpenVEX abgleichen. Eingabegrenzen, Parallelität und gemischte Agenten-/Ausstellerversionen testen. Den tatsächlich ausgehandelten mTLS-Schlüsselaustausch (`X25519MLKEM768`) getrennt von Konto- und Endschlüsseln (ECDSA P-384, optional RSA-3072) nachweisen.

**Abweichung zu Plan v3 (§§ 0, 4 und 5):** Nur bei **belegter Herstellerrolle** sind der vollständige CRA-Nachweis, die einschlägige CE-Kennzeichnung und die Versiegelung über `ppc-sealservice` Freigabekriterien für `v1.0.0`. Für **reinen Eigenbetrieb** sind sie kein Gate. Eine ungeklärte Rolle gilt nicht als Eigenbetrieb. Rollenprüfung, bereits geltende Pflichten, technische Sicherheits- und Paketnachweise bleiben erforderlich. Das Siegel ist eine Projektvorgabe, keine gesetzliche Konformitätserklärung.

**Technische Auskunft:** Lokale CLI und geschützte API, Aktualität der Bewertungen und Offline-Updateprüfung nachweisen. Fehlende oder veraltete Daten als unbekannt kennzeichnen. Bei Versiegelung ausschließlich Dokument- und Artefakt-Hashes übertragen und `ppc-nachweis/1` offline prüfen. Der Siegeldienst liegt außerhalb der Erneuerung.

**Stoppregel:** Fehlende, übersprungene, veraltete oder fehlgeschlagene Pflichtprüfungen, ungeklärte hohe Risiken oder fehlende unabhängige Zustimmung sperren die Freigabe. Im Piloten bei Abweichung Ausweitung stoppen, betroffene Automatik anhalten, sicheren Vorgänger oder gesperrte Bindung nachweisen und offene DNS-/CA-Vorgänge klären. Nie auf Pebble zurückschalten.

## 7. Offene Entscheidungen für Wolfgang und die Verantwortlichen

1. **Wer betreibt für wen?** Eigenbedarf oder Dritte, Rechtsträger, Zuständigkeit, Vertrieb, Supportdauer, vertraulicher Meldekanal, Bereitschaft, Vertretung und unabhängige Freigabeperson.
2. **Welche DNS-Infrastruktur?** Tatsächliche Validierungszone, zuständiger Domaininhaber, NS/Adressen, zweite Ausfallumgebung, gemessenes Replikationsbudget und CAA. Wo steht der private Aussteller, wer administriert ihn und wie wird er erreicht?
3. **Was ist das erste Profil?** Konkrete Testdomain für Staging und davon getrennter Produktivname, Host, Verbraucher, Listener/SNI, Wildcard-Regel, Schlüsselgenehmigung, Konto und Annahme der CA-Bedingungen. Noch kein Name und kein Konto sind hiermit freigegeben.
4. **Welche Dienstgarantien gelten?** Akzeptanz des Guard-Restrisikos, gemessene Erneuerungsreserve, maximaler Ausfall und zulässiger Datenverlust, Quoten, Alarmziele und Aufbewahrungsfristen. Die Kurzzeitklasse ist eine gesonderte Entscheidung außerhalb des Piloten.
5. **Wer entscheidet über jede Stufe?** Abnahmekriterien, Nachweisablage und Rückfallverantwortung bestätigen. Staging, Produktivpilot und Ausweitung sind getrennte menschliche Entscheidungen.

**Öffentlicher Entwicklerkontakt für allgemeine Projektfragen**

Wolfgang Preier · Sportplatzgasse 3, 7441 Pilgersdorf

<https://www.ppc.at> · <preier@ppc.at> · Telefon +43 664 8585826

Dies ist kein Sicherheits- oder Bereitschaftskanal. Für Sicherheitsmeldungen gilt der vertrauliche Weg nach [SECURITY.md](../SECURITY.md).
