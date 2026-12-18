<!-- SPDX-License-Identifier: Apache-2.0 -->

# Das vollständige Labor auf Debian 13 einrichten

**Ziel:** Auf einer freigegebenen Debian-13-Testmaschine (Trixie, amd64) die
[Laborsoftware 0.0.2](../LAB_VERSION) bauen, alle drei Verbraucher prüfen und
einen Versuch als zeitlich begrenzten systemd-Dienst betreiben. Das Ergebnis
ist ein kurzlebiges Testzertifikat für einen Namen unter `.lab.test`, kein
Zertifikat für einen erreichbaren Webauftritt.

`secure-acme-lab` startet den autoritativen DNS-Responder, die lokale Test-CA
Pebble, den Aussteller und den Agenten. `secure-acme-cli` spricht über einen
Unix-Socket mit dem Agenten. Erst bei der Aktivierung startet der Agent eine
eigene Instanz des gewählten TLS-Verbrauchers. **Alle drei Verbraucher werden
bereitgestellt, aber immer nur ein Profil pro Versuch verwendet:**

| Startparameter | Profil für `renew` | Name für die TLS-Prüfung |
|---|---|---|
| `nginx` | `web-nginx` | `nginx.lab.test` |
| `apache` | `web-apache` | `apache.lab.test` |
| `sedat` | `web-sedat` | `sedat.lab.test` |

Die Unit unten ist ein **Beispiel für den Laborbetrieb**, kein mitgeliefertes
Paket, kein Autostart und kein automatischer Erneuerungsdienst. Es gibt keinen
Schritt zu Let's Encrypt, auch nicht zum Staging. Keine DNS-Delegation, keine
Portweiterleitung, kein Import der Testwurzel in den Systemvertrauensspeicher.
Bestehende Webdienste und deren Zertifikatsverzeichnisse bleiben unberührt.

**Ablauf:** Abschnitte 1–4 prüfen Voraussetzungen, Quellstand und Funktion.
Erst in 5–6 entstehen Dienstkonto, Programmverzeichnis und Unit. Die
Abschnitte 7–9 für jedes Profil durchführen. Eine erfolgreiche Prüfung der
Unit-Datei ersetzt keinen Start auf der freigegebenen Maschine.

## 1. Ziel und Voraussetzungen prüfen

Erst nach Bestätigung von **Zielrechner und Installationsfreigabe** beginnen.
Bei Fernzugriff den SSH-Hostschlüssel mit dem hinterlegten Fingerabdruck
vergleichen. Stimmen Identität, System oder Freigabe nicht, hier aufhören.
Eine eigene Test-VM mit laufendem systemd, synchronisierter Uhr, freiem
Platz für Go- und Rust-Builds sowie beschreibbarem lokalem `/tmp` verwenden.
Für den Build braucht man ein eigenes normales Konto mit `sudo`, für den
späteren Dienst ein anderes Konto ohne Login. Keine produktiven Schlüssel
oder Benutzerkonten für das Labor verwenden.

Die Befehle bis einschließlich Abschnitt 6 in **derselben Bash** ausführen.
Eine neue Shell verhindert, dass die Buildpfade dauerhaft übernommen werden.
Bei einem Fehler nicht zum nächsten Abschnitt springen.

```bash
bash --noprofile --norc
set -euo pipefail
umask 077
hostnamectl --static
. /etc/os-release
test "$ID:$VERSION_ID:$(dpkg --print-architecture)" = debian:13:amd64
test "$(id -u)" -ne 0
test -d /run/systemd/system
test "$(timedatectl show -p NTPSynchronized --value)" = yes
df -h "$HOME" /tmp /
```

Die folgenden Schritte beschreiben eine **Ersteinrichtung**. Sind Konto,
Gruppe, Installationspfad oder Unit schon belegt, zuerst den Bestand klären.
Die Einrichtung nicht über einen laufenden Versuch schreiben.

```bash
BASE=/opt/secure-acme-lab
R=$BASE/0.0.2
UNITFILE=/etc/systemd/system/secure-acme-lab@.service
if getent passwd sadlab || getent group sadlab ||
   [[ -e "$BASE" || -L "$BASE" || -e "$UNITFILE" || -L "$UNITFILE" ]] ||
   systemctl cat secure-acme-lab@.service >/dev/null 2>&1; then
    echo 'Laborpfade, Unit oder Konto schon vorhanden – Abbruch.' >&2
    exit 1
fi
```

## 2. Pakete und genau den geprüften Quellstand beschaffen

Nur die Beschaffung braucht Netzzugang. Die signierten Trixie-Paketquellen
einschließlich Sicherheitsaktualisierungen müssen eingerichtet sein. Die
Änderungsliste von APT vor Bestätigung lesen. Nicht `nginx` oder `apache2`
als Systemdienst installieren. Die Bibliotheken für die später separat
entpackten Programme werden dagegen regulär von Debian gepflegt.

```bash
sudo apt-get update
sudo apt-get --no-install-recommends --no-remove install \
  ca-certificates curl git jq build-essential cmake pkg-config perl rustup \
  python3-venv util-linux iproute2 openssl bind9-dnsutils \
  libapr1t64 libaprutil1t64 libcrypt1 libpcre2-8-0 libssl3t64 libgcc-s1 zlib1g
```

Den vollständigen Commit aus der Freigabe beziehen. **Nicht `v0.0.2`
auschecken:** Dieser bestehende Git-Tag bezeichnet eine frühere Planung.
Das Labor besitzt keinen Release-Tag. [`LAB_VERSION`](../LAB_VERSION) ist
`0.0.2`. [`VERSION`](../VERSION) bezeichnet nur die Dokumentation: `0.0.9`
für diese Fassung, `0.0.8` am [vorigen Stand von main](https://github.com/WPreier/secure-acme-dns/commit/e3f404debb5729161a9524afc721b455f0b743ba)
und `0.0.7` am [ursprünglich geprüften Labor-Commit](https://github.com/WPreier/secure-acme-dns/commit/8a3c136a2766d86843b0ddf3d32814c99986f149).
Keiner der Dokumentationspatches ist eine Installationsfreigabe.

Als Quelle einen geprüften Git-Klon oder ein vollständiges Bundle mit dem
gewünschten Commit angeben. `https://github.com/WPreier/secure-acme-dns.git`
ist erst dann geeignet, wenn genau dieser Commit dort verfügbar ist. Das
Home-Verzeichnis muss ausführbare Dateien erlauben. Für Werkzeugpfade
unterstützt das Labor nur Buchstaben (ASCII), Ziffern und `/`, `.`, `_`, `-`.

```bash
W=$(mktemp -d "$HOME/sad-build.XXXXXXXX")
[[ "$W" =~ ^/[a-zA-Z0-9/_.-]+$ ]]
printf 'Privates Buildverzeichnis: %s\n' "$W"
read -r -p 'Quelle (absoluter Git-Pfad, Bundle oder HTTPS-URL): ' QUELLE
read -r -p 'Freigegebener Git-Commit (40 Hexzeichen): ' COMMIT
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]]
git clone --no-checkout --no-local -- "$QUELLE" "$W/src"
cd "$W/src"
git switch --detach "$COMMIT"
test "$(git rev-parse HEAD)" = "$COMMIT"
test "$(cat LAB_VERSION)" = 0.0.2
if [[ "$COMMIT" == 8a3c136a2766d86843b0ddf3d32814c99986f149 ]]; then
  test "$(cat VERSION)" = 0.0.7
elif [[ "$COMMIT" == e3f404debb5729161a9524afc721b455f0b743ba ]]; then
  test "$(cat VERSION)" = 0.0.8
else
  test "$(cat VERSION)" = 0.0.9
fi
test -z "$(git status --porcelain)"
```

## 3. Werkzeuge im privaten Buildverzeichnis vorbereiten

Das [Makefile](../Makefile) verlangt exakt Go **1.27.5**. Die Prüfsumme
gilt nur für das [offizielle Linux-amd64-Archiv](https://go.dev/dl/#go1.27.5).
Bei Abweichung abbrechen. Keine bestehende Go-Installation überschreiben.
Die Python-Pakete sind nur für die Vertragsprüfung nötig.

```bash
mkdir "$W"/{debs,tools,web}
curl -fsSL --proto '=https' --proto-redir '=https' \
  https://go.dev/dl/go1.27.5.linux-amd64.tar.gz -o "$W/go.tar.gz"
printf '%s  %s\n' 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 \
  "$W/go.tar.gz" | sha256sum -c -
tar -xzf "$W/go.tar.gz" -C "$W"
python3 -m venv "$W/schema"
"$W/schema/bin/python" -m pip install jsonschema==4.26.0 rfc3339-validator==0.1.4

unset GOROOT GOMODCACHE GOFLAGS LD_LIBRARY_PATH
export PATH="$W/go/bin:$W/schema/bin:$W/tools/bin:$W/web/usr/sbin:/usr/bin:/bin"
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPATH="$W/gopath" GOCACHE="$W/gocache"
test "$(go env GOVERSION)" = go1.27.5
go mod download
go mod verify
```

Für die echte DNS-01-Prüfung [Pebble 2.10.3](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3)
und für das dritte Profil [SeDat 0.3.1](https://github.com/WPreier/sedat/commit/d1f7d4190bc8c5aeffc321c7637df0f1b379070f)
wie in der [Labor-CI](../.github/workflows/labor.yml) bauen. Der Rust-Build
verwendet den angegebenen Commit samt `Cargo.lock`. Das Debian-Paket
[rustup](https://packages.debian.org/trixie/rustup) verwaltet den Compiler
hier nur unter `$W`. Alle Builds ohne `sudo` ausführen.

```bash
CGO_ENABLED=0 GOBIN="$W/tools/bin" go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
export RUSTUP_HOME="$W/rustup" CARGO_HOME="$W/cargo"
rustup toolchain install 1.100.1 --profile minimal --no-self-update
rustup run 1.100.1 cargo install --locked --debug --root "$W/tools" --bin sedat \
  --git https://github.com/WPreier/sedat --rev d1f7d4190bc8c5aeffc321c7637df0f1b379070f
go version -m "$W/tools/bin/pebble"
"$W/tools/bin/sedat" --version
```

Die Debian-Pakete [nginx](https://packages.debian.org/trixie/amd64/nginx/filelist)
und [apache2-bin](https://packages.debian.org/trixie/amd64/apache2-bin/filelist)
**nur herunterladen und in `$W/web` entpacken**. Dadurch laufen keine
Paket-Startskripte. Apache sucht die vier Module relativ zur Binärdatei.

```bash
(
  cd "$W/debs"
  apt-get download nginx apache2-bin
  for paket in ./*.deb; do
    dpkg-deb --show "$paket" | tee -a "$W/webpakete.txt"
    dpkg-deb --extract "$paket" "$W/web"
  done
)
MODULE=("$W"/web/usr/lib/apache2/modules/mod_{mpm_event,authz_core,socache_shmcb,ssl}.so)
nginx -v
apache2 -v
LC_ALL=C ldd "$W"/web/usr/sbin/{nginx,apache2} "${MODULE[@]}" "$W/tools/bin/sedat" \
  | tee "$W/bibliotheken.txt"
if grep -q 'not found' "$W/bibliotheken.txt"; then exit 1; fi
```

## 4. Die Installation erst nach erfolgreicher Abnahme fortsetzen

Ab jetzt braucht das Labor **keinen Internetzugang**. Das folgende Kommando
erzeugt einen eigenen Netznamensraum, aktiviert darin nur `lo` und gibt die
Root-Rechte vor dem Build wieder ab. Es ändert weder die Netzkonfiguration
des Hosts noch laufende Dienste. Kein Ausweichen auf einen ungeschützten
Lauf, wenn Namespaces auf der Maschine nicht verfügbar sind.

```bash
cd "$W/src"
sudo /usr/bin/unshare --net -- /bin/sh -ec '
  /usr/sbin/ip link set lo up
  /usr/sbin/ip -br address
  exec /usr/sbin/runuser -u "$1" -- /usr/bin/env -i \
    HOME="$2" PATH="$3" GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off \
    GOPATH="$4/gopath" GOCACHE="$4/gocache" \
    /usr/bin/make -j1 check race fuzz integration
' sh "$(id -un)" "$HOME" "$PATH" "$W"
(cd bin && sha256sum -c SHA256SUMS.txt)
test -z "$(git status --porcelain)"
bin/secure-acme-cli cra-info --json | jq -e --arg rev "$COMMIT" \
  '.product | .version == "0.0.2" and .git_commit == $rev and .modified == false and .cgo_enabled == false'
```

Erwartet: nur `lo`, zwei erfolgreiche Binärprüfsummen, bestandene
Vertrags-, Race- und Fuzztests sowie `PASS` für `TestLab` und
`TestLiveRollback` mit **nginx, apache und sedat**. Die
[Integrationstests](../tests/integration/lab_test.go) beobachten den TXT-Wert
und seine Bereinigung, `not_due`, den neuen Schlüssel bei der Erneuerung und
eine frische TLS-Verbindung. Übersprungene Profile sind keine Abnahme.
Die Prüfsummen erkennen Kopierfehler; sie ersetzen keine Signatur.

## 5. Unprivilegiertes Konto und Programmverzeichnis anlegen

`sadlab` hat keine Login-Shell und darf die Programme nicht ändern.
Der Starter, die Teilprozesse und später die CLI verwenden **dieselbe UID**.
Keine fremden Prozesse unter diesem Konto ausführen.

```bash
sudo /usr/sbin/useradd --system --user-group --no-create-home \
  --home-dir /nonexistent --shell /usr/sbin/nologin sadlab
sudo mkdir -p -m 0755 /opt
sudo mkdir -m 0755 "$BASE"
sudo install -d -o root -g root -m 0755 "$R" "$R/bin" "$R/lib/apache2/modules"
sudo install -o root -g root -m 0755 bin/secure-acme-{lab,cli} \
  "$W"/tools/bin/{pebble,sedat} "$W"/web/usr/sbin/{nginx,apache2} "$R/bin/"
sudo install -o root -g root -m 0644 "${MODULE[@]}" "$R/lib/apache2/modules/"
sudo install -o root -g root -m 0644 bin/SHA256SUMS.txt "$R/bin/"
sudo install -o root -g root -m 0644 LAB_VERSION LICENSE NOTICE SECURITY.md \
  "$W/webpakete.txt" "$R/"
(
  cd "$R/bin"
  sudo -u sadlab -- sha256sum -c SHA256SUMS.txt
  sudo -u sadlab -- ./secure-acme-lab --version
  sudo -u sadlab -- ./secure-acme-cli version
)
```

Beide Versionsausgaben müssen `0.0.2` lauten. Keine Verzeichnisse unter
`/etc/nginx`, `/etc/apache2` oder `/etc/sedat` anlegen. Die benötigten
Konfigurationen, Schlüssel und Auftragsdateien erzeugt der Starter pro
Versuch selbst unter `/tmp/secure-acme-lab-<Zahl>`.

## 6. systemd-Vorlage für manuell gestartete Versuche

`PrivateNetwork=yes` beschränkt den Versuch auf das eigene Loopback.
Die Vorprüfung bricht ab, wenn nicht genau `lo` sichtbar ist. `PrivateTmp=yes`
trennt das Arbeitsverzeichnis vom normalen `/tmp`. `KillMode=mixed` gibt dem
Starter zuerst Gelegenheit, die eigenen Kindprozesse zu beenden und aufzuräumen.
Der Lauf endet spätestens nach 30 Minuten. Kein `[Install]`, kein `enable`,
kein automatischer Neustart mit vermeintlich derselben CA.

```bash
cat > "$W/secure-acme-lab@.service" <<'UNIT'
[Unit]
Description=secure-acme-dns Labor (%i)
After=time-sync.target

[Service]
Type=exec
User=sadlab
Group=sadlab
WorkingDirectory=/opt/secure-acme-lab/0.0.2
Environment=PATH=/opt/secure-acme-lab/0.0.2/bin
ExecStartPre=:/bin/sh -ec 'set -- /sys/class/net/*; test "$*" = /sys/class/net/lo'
ExecStart=/opt/secure-acme-lab/0.0.2/bin/secure-acme-lab %i
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
UMask=0077
LimitCORE=0
Restart=no
KillMode=mixed
TimeoutStopSec=30s
RuntimeMaxSec=30min
StandardOutput=journal
StandardError=journal
UNIT
systemd-analyze verify "$W/secure-acme-lab@.service"
sudo install -o root -g root -m 0644 "$W/secure-acme-lab@.service" "$UNITFILE"
sudo systemctl daemon-reload
sudo systemctl cat secure-acme-lab@nginx.service
```

Die angezeigte Unit mit der Vorlage vergleichen. Bei fremden Ergänzungen
oder unerwarteten Pfaden nicht starten. Das private Buildverzeichnis wird
für den Betrieb nicht benötigt. Mit `exit` die Build-Bash verlassen.

## 7. Einen Versuch starten und die CLI verbinden

In der normalen Administrationsshell zuerst `nginx`, nach dem Stoppen in
Abschnitt 9 nacheinander `apache` und `sedat` einsetzen.

```bash
PROFIL=nginx
UNIT="secure-acme-lab@$PROFIL.service"
sudo systemctl start "$UNIT"
sudo systemctl status --no-pager "$UNIT"
LAUF=$(sudo systemctl show -p InvocationID --value "$UNIT")
[[ "$LAUF" =~ ^[0-9a-f]{32}$ ]] &&
sudo journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$LAUF"
```

`active` bedeutet bei `Type=exec` zunächst nur, dass der Prozess läuft.
**Erst die einzelne Pfadzeile** `/tmp/secure-acme-lab-…` im Journal dieses
Laufs bedeutet, dass der Starter bereit ist. Falls nötig den letzten Befehl
wiederholen. Bei Fehlern Abschnitt 10 beachten. Nicht nach dem jüngsten
Verzeichnis suchen oder einen Pfad aus einem früheren Lauf übernehmen.

Die normale Host-Shell sieht weder dieses `/tmp` noch die Laborports.
Deshalb eine zweite, temporäre Unit mit derselben UID und den beiden privaten
Namensräumen öffnen. `Requisite` verhindert das Anstoßen eines neuen Labors.

```bash
read -r -p 'Exakter Laborpfad aus dem aktuellen Journal: ' LAB
[[ "$LAB" =~ ^/tmp/secure-acme-lab-[0-9]+$ ]] &&
sudo systemd-run --wait --collect --pty --service-type=exec \
  --uid=sadlab --gid=sadlab --working-directory=/opt/secure-acme-lab/0.0.2 \
  -p "Requisite=$UNIT" -p "After=$UNIT" -p "JoinsNamespaceOf=$UNIT" \
  -p PrivateTmp=yes -p PrivateNetwork=yes -p ProtectSystem=strict \
  -p ProtectHome=yes -p NoNewPrivileges=yes -p UMask=0077 -p LimitCORE=0 \
  --setenv="LAB=$LAB" --setenv="PROFIL=$PROFIL" --setenv=HISTFILE=/dev/null \
  --setenv=PATH=/opt/secure-acme-lab/0.0.2/bin:/usr/bin:/bin \
  /bin/bash --noprofile --norc -i
```

**Ab hier in der Laborshell.** Bei falscher UID, mehr als `lo`, fehlendem
Socket oder falschen Rechten die Shell verlassen und die Unit stoppen.

```bash
id -un
ip -br address
ss -lntu
stat -c '%U %a %n' "$LAB" "$LAB/webhook.sock"
curl --disable --noproxy '*' --fail --silent --show-error \
  --unix-socket "$LAB/webhook.sock" http://localhost/v1/cra-status |
  jq -e '.product | select(.component == "secure-acme-lab" and .version == "0.0.2")'
dig @127.0.0.1 -p 8053 "$PROFIL.lab.test." CAA +norecurse +short
dig @127.0.0.1 -p 8053 "_acme-challenge.$PROFIL.lab.test." CNAME +tcp +norecurse +short
```

Erwartet: `sadlab`, Verzeichnis `700`, Socket `660`, CAA `0 issue "pebble.lab.test"`
und CNAME auf `<Profil>.auth.lab.test.`. Die Ports liegen nur auf `127.0.0.1`:
`8053` UDP/TCP für DNS, `14000` und `15000` für Pebble samt Verwaltung,
`19443` für den mTLS-Aussteller. `18443` für TLS kommt **erst bei Aktivierung**
hinzu, bei SeDat zusätzlich `18080` und `18081`. Nie die Verwaltungsports
freigeben oder die Socket-Rechte lockern.

## 8. Ausstellen, live prüfen und erneuern

Das folgende Beispiel nimmt **einen** Auftrag an, fragt nur dessen `order_id`
ab und prüft die Verbindung gleich nach `activated`. Das ist wichtig, weil die
Testzertifikate nur rund 30 Sekunden gelten. `202` allein bedeutet lediglich
„angenommen“. `reference` ist nicht die Auftrags-ID.

```bash
bestellen() (
  set -euo pipefail
  antwort=$(secure-acme-cli renew "$LAB" "web-$PROFIL") || { echo "$antwort"; exit 1; }
  echo "$antwort"
  if jq -e '.http_status == 200 and .result.state == "not_due"' <<<"$antwort" >/dev/null; then
    exit 0
  fi
  id=$(jq -er 'select(.http_status == 202) | .order_id' <<<"$antwort")
  for versuch in {1..20}; do
    status=$(secure-acme-cli status "$LAB" "$id") || { echo "$status"; exit 1; }
    echo "$status"
    if jq -e '.result.state == "activated"' <<<"$status" >/dev/null; then
      openssl s_client -brief -tls1_3 -connect 127.0.0.1:18443 \
        -servername "$PROFIL.lab.test" -verify_hostname "$PROFIL.lab.test" \
        -verify_return_error -CAfile "$LAB/root.pem" -no-CApath -no-CAstore </dev/null
      openssl x509 -in "$LAB/consumer/live/fullchain.pem" -noout -serial -dates -fingerprint -sha256
      exit 0
    fi
    sleep 1
  done
  echo "Noch nicht bestätigt. Nur Status von $id abfragen." >&2
  exit 1
)
bestellen
```

Bei Erfolg meldet OpenSSL `Verification: OK`. Die Laborwurzel gilt nur für
diesen Aufruf. Danach die **direkte** TXT-Zieladresse prüfen:

```bash
dig @127.0.0.1 -p 8053 "$PROFIL.auth.lab.test." TXT +norecurse +noall +comments +authority
```

Erwartet: `NOERROR`, `ANSWER: 0` und SOA, kein Timeout und kein `SERVFAIL`.
Der CNAME bleibt bestehen. Sofortiges erneutes `bestellen` ergibt vor der
Fälligkeit `200 / not_due`. Ab der Hälfte der tatsächlichen kurzen Laufzeit
erneut `bestellen`: neue ID, neue Seriennummer und neuer Fingerabdruck.
Die Integration prüft zusätzlich den Schlüsselwechsel. `activated` ist eine
Bestätigung zum Aktivierungszeitpunkt, keine dauerhafte Verfügbarkeitsgarantie.

## 9. Stoppen, Profil wechseln und entfernen

Zuerst `exit` in der Laborshell. Dann **in der Administrationsshell**:

```bash
sudo systemctl stop "$UNIT"
sudo systemctl show -p ActiveState -p Result "$UNIT"
```

Nach regulärem Stopp `inactive` und `success` erwarten. Für das nächste
Profil Abschnitt 7 mit neuem `PROFIL` beginnen. Jeder Start erzeugt eine
neue CA, neue Schlüssel, Aufträge und ein neues Verzeichnis. Alte Aufträge
sind danach nicht mehr abrufbar. Keine Laufzeitdaten sichern oder
wiederherstellen. Reste nach einem Absturz als vertraulich behandeln.
Keine Schlüssel, Challenge-Werte, Auftragsdateien oder unbereinigten
Protokolle in Tickets, Versionsverwaltung oder Sicherungen übernehmen.

**Update oder Rückkehr zu einem früheren Build:** Vorher alle Versuche
stoppen. Den geprüften Build in einem eigenen Versionsverzeichnis belassen,
bei einem Wechsel alle Pfade der Vorlage gemeinsam ändern, die Unit erneut
prüfen, `daemon-reload` und die Abnahme für alle drei Profile wiederholen.
Die entpackten Webserver, Pebble und SeDat werden **nicht** durch ein
`apt upgrade` der Systembibliotheken aktualisiert. Ihre Stände bei jedem
Neuaufbau separat prüfen. Kein Zurückspielen alter Auftragsstände.

**Vollständig entfernen:** `systemctl list-units --all 'secure-acme-lab@*'`
prüfen, Laborshells schließen und jede aktive Instanz einzeln stoppen.
Nur wenn die Vorlage, das Versionsverzeichnis und `sadlab` ausschließlich
für diese Anleitung neu angelegt wurden und keine fremden Dateien enthalten:

```bash
sudo rm -- /etc/systemd/system/secure-acme-lab@.service
sudo systemctl daemon-reload
sudo rm -rI -- /opt/secure-acme-lab/0.0.2
sudo rmdir /opt/secure-acme-lab
sudo /usr/sbin/userdel sadlab
```

Die gleichnamige Gruppe nur entfernen, wenn sie noch existiert, leer ist
und nicht anderweitig verwendet wird. Das notierte private Buildverzeichnis
nach Prüfung als Buildbenutzer entfernen. Keine gemeinsamen Pakete,
Systemdienste oder fremden `/tmp`-Verzeichnisse löschen.

## 10. Wenn etwas nicht funktioniert

| Beobachtung | Sicherer nächster Schritt |
|---|---|
| `Go 1.27.5 erforderlich` oder Schemafehler | `command -v go gofmt python3`, `go env GOVERSION` und `git status` prüfen. Den privaten `PATH` aus Abschnitt 3 wiederherstellen. Keine Prüfung überspringen. |
| Keine synchronisierte Systemzeit | `timedatectl status` und den Zeitdienst prüfen. Der Starter liest zusätzlich den Kernelstatus über `adjtimex`. Die Uhr nicht für den Erneuerungstest verstellen. |
| `NAMESPACE`, kein `lo` oder kein Laborpfad | `sudo journalctl -u "$UNIT" -b --no-pager` und `sudo systemctl cat "$UNIT"` prüfen. Auf einem geeigneten Testsystem fortsetzen, die Isolation nicht abschalten. |
| Socket fehlt, `403` oder kein bestätigtes Ergebnis | Lauf-ID, Pfad, UID, Rechte und beide privaten Namensräume prüfen. Keine neue Bestellung auf Verdacht. |
| `503`, Zeitüberschreitung oder `outcome_unknown` | `AUFTRAGS_ID` auf die ausgegebene `order_id` setzen und ausschließlich `secure-acme-cli status "$LAB" "$AUFTRAGS_ID"` abfragen. Bei unklarem Ergebnis den Versuch beenden. |
| `cleanup_pending` | Die TXT-Bereinigung ist noch nicht bestätigt. Status weiter prüfen, keine Zonendateien oder fremden Einträge löschen. |
| `activation_failed` | Modulpfade, Bibliotheken, freien Speicher und Laborports prüfen. Nur die vorherige gültige Generation darf zurückfallen, sonst stoppt die Testinstanz. Keine echten Dienste neu laden. |

Weitere Details: [Webhook, Zustände und Rückfall](06-labor-0.0.1.md),
[Sicherheitsgrenzen](../SECURITY.md) und Debian-Handbuch zu
[PrivateNetwork/PrivateTmp](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html),
[JoinsNamespaceOf](https://manpages.debian.org/trixie/systemd/systemd.unit.5.en.html)
und [systemd-run](https://manpages.debian.org/trixie/systemd/systemd-run.1.en.html).
