<!-- SPDX-License-Identifier: Apache-2.0 -->

# Labor 0.0.1 und 0.0.2: vom lokalen Auftrag zum ausgelieferten Zertifikat

**Ziel:** Ein lokaler Dienst bestellt für sein festes Testprofil ein Zertifikat
und erneuert es mit einem neuen Schlüssel. Ein zweiter TLS-Client prüft, was
der Verbraucher tatsächlich ausliefert. Kein öffentlicher DNS-Eintrag, keine
echte Domain und kein Konto bei einer öffentlichen CA sind dafür nötig.

Der in `0.0.1` eingeführte Ablauf gilt unverändert für die
[Laborsoftware `0.0.2`](../LAB_VERSION). Für die Einrichtung als isolierter
Testdienst siehe [Installation auf Debian 13](07-installation-debian-13.md).
Die folgenden Befehle zeigen den direkten Start ohne systemd. Die
[Dokumentationsversion `0.0.9`](../VERSION) präzisiert das
[Produktivkonzept](produktiv-acme-dns.plan.md) und das
[Prüfbriefing](pruefbriefing-produktiv.md), ohne den Laborablauf zu ändern.
Der [Plan v3](05-implementierungsplan-v3.md)
nennt den ersten Labor-Meilenstein `v0.1.0`. Hier wird dessen technischer
Kern erprobt, ohne diesen Meilenstein als freigegeben zu erklären oder
einen bestehenden Tag umzudeuten.

## 1. Vorbereiten

Eine isolierte Linux-Testumgebung mit synchronisierter Uhr und eigenem
**unprivilegiertem** Benutzer verwenden. Keine fremden Prozesse derselben
UID, produktiven Schlüssel, weitergeleiteten Ports oder echten Zonen.
Werkzeuge und Module vorab beschaffen, dann den Internetzugang der
Testumgebung sperren. Die Programme verwenden ausschließlich Unix-Sockets
und IPv4-Loopback. Sie richten selbst keine Firewall ein.

| Wofür | Voraussetzung |
|---|---|
| Bauen und lokale Go-Tests | Go **1.27.5**, GNU Make, `sha256sum`; einzige zusätzliche Go-Laufzeitbibliothek: `golang.org/x/sys` **v0.51.0** |
| Schema- und Inventarprüfung | Python 3 mit `jsonschema` 4.26.0 und `rfc3339-validator` 0.1.4; nur zum Testen |
| Race-Test | C-Compiler für den Go-Race-Detektor; die beiden Laborprogramme werden mit `CGO_ENABLED=0` gebaut |
| Vollständiger Durchlauf | `pebble` 2.10.3, `nginx`, `apache2` mit Debian-/Ubuntu-Modulen und `sedat` 0.3.1 im `PATH`. Für einen einzelnen Versuch genügen Pebble und der gewählte Verbraucher. |

Beispiel für ein privates Werkzeugverzeichnis. Die Befehle zum **Beschaffen**
benötigen Netz, die Ausstellung danach nicht. Bei bereits vorhandenen
Werkzeugen den jeweiligen Schritt überspringen. Für SeDat werden eine
aktuelle stabile Rust-Toolchain, C-Compiler und CMake benötigt.

```sh
TOOLS=$(mktemp -d)
export PATH="$TOOLS/bin:/usr/sbin:$PATH"
CGO_ENABLED=0 GOBIN="$TOOLS/bin" go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
cargo +stable install --locked --debug --root "$TOOLS" --bin sedat \
  --git https://github.com/WPreier/sedat --rev d1f7d4190bc8c5aeffc321c7637df0f1b379070f
python3 -m venv "$TOOLS/schema"
. "$TOOLS/schema/bin/activate"
python3 -m pip install jsonschema==4.26.0 rfc3339-validator==0.1.4
go mod download
make build
```

nginx und Apache müssen **nicht als Dienste installiert oder gestartet** sein.
Zum reinen Entpacken der Ubuntu-Pakete siehe [CI-Rezept](../.github/workflows/labor.yml).
Vertrauenswürdige, absolute Werkzeugpfade ohne Leerzeichen verwenden. Das
Labor erzeugt alle Konfigurationen selbst, ruft keine Shell-Hooks und kein
`systemctl` auf und schreibt nichts nach `/etc`.

## 2. Automatisch prüfen

```sh
make check        # Format, go vet, Modulintegrität, Tests, Schemas und beide Binärdateien
make race         # Nebenläufigkeit
make fuzz         # JSON- und DNS-Eingabegrenzen
make integration  # Echte Prozesse, nacheinander; keine ausgelassenen Verbraucher
```

`bin/SHA256SUMS.txt` enthält lokale Prüfsummen, keine Signatur. Die
[Vertragsprüfung](../tests/contracts.py) gleicht Version, Go-Toolchain,
Modulprüfsumme, CGO-Status, Lizenztexte und eingebettete Dokumente mit den
gebauten Programmen ab. Für reine Go-Tests genügt `CGO_ENABLED=0 go test ./...`.
Ein fehlendes externes Werkzeug muss `make integration` scheitern lassen.

Die Integrationstests verwenden feste Ports. Keine zweite Instanz parallel
im selben Netznamensraum starten. Frei sein müssen auf `127.0.0.1`:
`8053` (DNS, UDP/TCP), `14000` und `15000` (Pebble und dessen lokale
Testverwaltung), `19443` (Aussteller, mTLS) und `18443` (TLS-Verbraucher).
Für SeDat zusätzlich `18080` und `18081`. Pebbles Testverwaltung darf nie
aus dem isolierten Versuch heraus erreichbar sein.

## 3. Einen Auftrag selbst auslösen

In Terminal 1 genau **ein** Profil auswählen und den Prozess laufen lassen:

```sh
bin/secure-acme-lab nginx
```

Die erste Ausgabe ist das neu erzeugte private Laborverzeichnis. In Terminal 2
den tatsächlich ausgegebenen Pfad einsetzen. Der erste Aufruf liefert die
`order_id`; für den zweiten **diese ID** und nicht die `reference` verwenden.

```sh
LAB=/tmp/secure-acme-lab-123456789
bin/secure-acme-cli renew "$LAB" web-nginx
bin/secure-acme-cli status "$LAB" AUFTRAGS-ID
```

| Startparameter | Freigegebenes Profil | TLS-Name |
|---|---|---|
| `nginx` | `web-nginx` | `nginx.lab.test` |
| `apache` | `web-apache` | `apache.lab.test` |
| `sedat` | `web-sedat` | `sedat.lab.test` |

`202` heißt **dauerhaft angenommen**, noch nicht ausgeliefert. Erneut
`status` abfragen. Erst `activated` bestätigt die geprüfte Auslieferung.
Mit OpenSSL lässt sich diese zusätzlich lokal kontrollieren:

```sh
openssl s_client -connect 127.0.0.1:18443 -servername nginx.lab.test \
  -verify_hostname nginx.lab.test -verify_return_error -CAfile "$LAB/root.pem" </dev/null
```

Noch einmal `renew` ergibt zunächst `200` und `not_due`. Für den Test setzt
Pebble eine sehr kurze Gültigkeit (rund 30 Sekunden). Ab der Hälfte der
**tatsächlich erhaltenen** Laufzeit erneut `renew` ausführen: neue Auftrags-ID,
neuer Schlüssel, neues Zertifikat. Bei mindestens zehn Tagen wäre die
Fallback-Schwelle zwei Drittel von `notBefore` bis `notAfter`. Die Schwelle
bleibt beim Aussteller gespeichert. Es gibt noch keinen automatischen
Erneuerungsdienst. Jeder CLI-Aufruf von `renew` erstellt eine neue ID.

**Beenden:** Strg+C im ersten Terminal beendet die eigenen Testprozesse
und entfernt ihr temporäres Verzeichnis. Dann ist auch die flüchtige CA
verloren. Für den nächsten Versuch neu starten. Reste eines abgebrochenen
Versuchs enthalten private Schlüssel: nicht weitergeben, nicht einchecken,
nicht wiederverwenden und nach Ende des Versuchs vertraulich entfernen.

## 4. Was der Webhook akzeptiert

HTTP am Dateisocket `$LAB/webhook.sock`, Modus `0660`, Elternverzeichnis
`0700`. Der Laborstarter hält den Listener und übergibt ihn dem Agenten als
Dateideskriptor. Der Agent prüft die Linux-Peer-UID (`SO_PEERCRED`) unabhängig
von Headern. Keine öffentliche Webhook-Adresse. Das Labor installiert keine
systemd-Units und bildet keine Trennung durch mehrere Betriebssystemkonten nach.

`POST /v1/renew`, `Content-Type: application/json` (optional `charset=utf-8`),
maximal 4.096 Byte, genau ein JSON-Objekt mit vier Feldern. Beispiel für die
**Form**, nicht zum Wiederverwenden: Zeitstempel durch die aktuelle UTC-Zeit
mit `Z` und ID durch eine neue kleingeschriebene UUIDv4 ersetzen.

```json
{
  "protocol_version": 1,
  "profile_id": "web-nginx",
  "order_id": "a947e303-0097-4104-814b-2d4ae5de8eac",
  "requested_at": "2026-12-16T21:30:00Z"
}
```

Kein Domain-, TXT-, Schlüssel-, CSR-, URL-, Pfad-, Befehls- oder
`force_reason`-Feld. Maßgeblich sind die [Schemas](../schemas/) und zusätzlich
die Prüfung der Rohbytes: kein zweites Objekt, `null`, doppelte Schlüssel,
Typ- oder Groß-/Kleinschreibungsfehler, Steuerzeichen, ungültiges UTF-8 oder
mehr als acht Ebenen. Das Profil ist nicht frei konfigurierbar. Bei einer
geänderten Freigabe oder Identität wird keine neue Wirkung zugelassen.

| HTTP | Bedeutung und nächster Schritt |
|---|---|
| `200` | Nicht fällig oder autorisierte Statusauskunft. |
| `202` | Der Aussteller hat den Auftrag gesichert. Dieselbe ID mit **bytegleichem** Körper im Zeitfenster gibt denselben Auftrag zurück. |
| `400`, `413`, `415` | Ungültige Eingabe/Zeit, zu großer Körper oder falscher Medientyp. Für Neuannahme höchstens ±90 Sekunden Abweichung und synchronisierte Linux-Uhr. |
| `403`, `404` | Keine Berechtigung bzw. unbekannter oder fremder Auftrag. Keine Details zu fremden IDs. |
| `409` | Gültiger, aber veränderter Körper zur selben ID. Nicht umdeuten. |
| `429` | Quote oder paralleler Auftrag. `Retry-After` beachten und Status prüfen. Pro Lauf höchstens ein offener Auftrag, 32 Ausstelleraufträge, 64 lokale IDs. |
| `503` | Keine verlässliche Bestätigung. Auftrags-ID und ggf. lokale Referenz behalten. Zuerst Status abgleichen, keine neue Bestellung auf Verdacht. |

`GET /v1/orders/{order_id}` ist rein lesend, auch nach dem Zeitfenster.
Nur ein Client, der den ursprünglichen Körper besitzt, kann ihn innerhalb
des Fensters unverändert erneut senden. Die CLI gibt JSON mit ID, HTTP-Code
und Ergebnis aus; Rückgabewert `0` bei erfolgreicher Anfrage, `1` bei
Fehler oder gesperrtem Ergebnis, `2` bei falschem Aufruf.

## 5. Wie die Bestätigung zustande kommt

1. Der Agent erzeugt einen ECDSA-P-384-Schlüssel und CSR. Er speichert
   Auftrag, Körper-Hash und Schlüssel vor dem Senden. Nur der CSR geht mit
   der Zuordnung über gegenseitig geprüftes TLS 1.3 (`X25519MLKEM768`) an
   den Aussteller. Der hybride Schlüsselaustausch ist keine PQC-Signatur.
2. Der Aussteller prüft Identität, UID, Profilstand, CSR-Signatur, Kurve und
   exakten DNS-SAN. Konto, Testwurzel und Agenten-Pin gehören zum Zustand.
   Keine freien CA-Adressen, Proxy-Umgebungsvariablen oder Redirects. Nur
   das festgelegte lokale Pebble-Directory und sein Laborprofil `classic`.
3. Ein separater autoritativer DNS-Prozess liest die Zonenansicht. Vor der
   Bestellung muss der CAA-Eintrag des Zertifikatsnamens ausdrücklich den
   Testaussteller `pebble.lab.test` erlauben. Im nginx-Profil verweist
   `_acme-challenge.nginx.lab.test.` per CNAME
   auf `nginx.auth.lab.test.`. Der Aussteller prüft Alias und direkten TXT
   über DNS vor der Challenge-Bestätigung. Pebble löst selbst auf; die
   Testvalidierung wird nicht übersprungen. TTL und negatives Cache-Budget
   der Laborzone betragen je eine Sekunde, das Sichtfenster vier Sekunden.
4. Nach der Finalisierung prüft der Aussteller die Kette und gibt nur den
   eigenen TXT-Verweis frei. Gleiche Werte anderer Eigentümer bleiben erhalten.
   Bei ungeklärter Bereinigung bleibt der Auftrag `cleanup_pending`. Erst
   danach erhält der Agent die Kette und prüft noch einmal Schlüssel, SAN,
   Server-EKU, Gültigkeit und die zum Versuch gehörende Zertifikatskette.
5. nginx und Apache erhalten eine atomar umgeschaltete Generation,
   Konfigurationstest (`nginx -t` bzw. `apache2 -t`) und Reload des eigenen
   Vordergrundprozesses (HUP bzw. graceful USR1). SeDat behält beide
   PEM-Inodes für Landlock; die Dateien werden synchronisiert. Es folgen
   `--validate`, Admin-Socket-`reload` mit bestätigtem TLS-Wechsel und `ready`.
   Für alle drei muss ein frischer SNI-Handshake exakt die erwartete Kette
   liefern. Erst dann quittiert der Agent den Blatt-Fingerabdruck.

**Fehler und Neustart:** Agent und Aussteller führen je einen Auftragsspeicher
mit einem Schreiber, exklusivem Verzeichnisschloss, Prüfsumme, atomarem
Dateiaustausch und `fsync` für Datei und Verzeichnis. Die letzte geprüfte TLS-Generation bleibt getrennt vom
Kandidaten erhalten. Nach einem unterbrochenen Wechsel wird sie vor dem
Start rekonstruiert. Schlägt die Aktivierung fehl, wird eine noch gültige
Vorgängergeneration erneut geladen und live geprüft. Scheitert auch das,
stoppt die TLS-Testinstanz. `activation_failed` nicht automatisch übergehen.

Bei unbekanntem Ausgang von `newOrder` bleibt der Auftrag `outcome_unknown`;
der Aussteller meldet die Referenz auf stderr und bestellt nicht erneut.
Bei bekannter Order-URL wird ihr Zustand gelesen. Fehlende oder beschädigte
Speicherstände werden nicht neu initialisiert. Einen durch Signal verlorenen
Worker kann der Starter während desselben Pebble-Laufs einmal neu starten.
Kein automatischer Neustart von Pebble oder nach einem gemeldeten
Zustandsfehler. Bei Unsicherheit den Versuch beenden. Keine Sicherung
zurückspielen: Es gibt noch keinen externen Rückrollschutz.

## 6. Nachweise und bewusste Grenzen

Die lokalen Befehle `cra-info [--json]`, `licenses`, `sbom` und `vex` von
`secure-acme-cli` benötigen keinen laufenden Dienst. Die drei authentisierten
GET-Endpunkte `/v1/cra-status`, `/v1/cra-sbom` und `/v1/cra-vex` liefern nur
freigegebene Builddaten und statische Dokumente. CLI und Agent melden jeweils
den Hash **ihrer eigenen Binärdatei**. Kein Online-Updatecheck. Das VEX benennt
die dokumentierte Laborgrenze `SAD-LAB-001`, keine externe CVE. Support,
Gesamtbewertung, Meldewege und Einschränkungen: [SECURITY.md](../SECURITY.md).

| Geprüfte Linux-Umgebung (amd64) | Programme | Nachweis |
|---|---|---|
| Ubuntu 24.04.5 LTS | nginx 1.24.0, Apache 2.4.58, SeDat 0.3.1 | Erst- und Neuausstellung, TXT sichtbar und wieder entfernt, SNI, Rückfall |
| Debian 13.8, isolierter Userspace mit eigenem Netzwerk-Namensraum ohne Außenverbindung | nginx 1.26.3, Apache 2.4.71, SeDat 0.3.1 | Gleicher Ablauf, gleicher VM-Kernel; keine separat gebootete systemd-VM |

Beide Läufe verwenden [Pebble 2.10.3](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3)
und [diesen SeDat-Stand](https://github.com/WPreier/sedat/commit/d1f7d4190bc8c5aeffc321c7637df0f1b379070f).
Die [Integration](../tests/integration/lab_test.go) beobachtet die tatsächliche
DNS-Antwort und beide verschiedenen Schlüssel. Beim [Rückfalltest](../internal/consumer/adapter_test.go)
wird das zweite Prüfergebnis gezielt abgelehnt; Konfigurationstest, Reload
und TLS-Prüfung laufen mit echten Verbrauchern. Fehlende Annahme, verlorene
Quittungen, Neustartgrenzen, Zeitfehler und voller Speicher werden zusätzlich
deterministisch in Go-Tests simuliert.

**Nicht Teil von 0.0.1 oder 0.0.2:** öffentliche Delegation, unabhängige zweite DNS-Instanz,
DNSSEC, Wildcards, RFC 2136/TSIG, ARI, Eskalationsstufen und harte Ablaufsperre,
Staging oder Produktion, Pakete, Updateprüfung, Siegeldienst und Freigabe.
`activated` beschreibt die letzte erfolgreiche Aktivierung, keine laufende
Verfügbarkeits- oder Ablaufgarantie. Ein abgelaufenes Zertifikat ist kein
Rückfallziel, verhindert aber keine neue Ausstellung.
