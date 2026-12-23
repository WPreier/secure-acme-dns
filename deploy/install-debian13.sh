#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Schnelle Installation / Update von acme-dns-service auf Debian 13 (z. B. acme-dns.brz.co.at)
set -euo pipefail

BIN_SRC="${1:-bin/acme-dns-service-linux-amd64}"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Fehler: Binary $BIN_SRC nicht gefunden. Zuerst 'make build-linux' ausführen." >&2
  exit 1
fi

CONFIG=/etc/acme-dns-service/config.json
PLACEHOLDER_TOKEN="BITTE-DURCH-LANGES-ZUFALLSTOKEN-ERSETZEN"
PLACEHOLDER_PASS="BITTE-PASSWORT-SETZEN"

# Vor dem Stoppen prüfen, damit ein laufender Dienst bei einem Abbruch weiterläuft.
if sudo test -f "$CONFIG" && sudo grep -qF -e "$PLACEHOLDER_TOKEN" -e "$PLACEHOLDER_PASS" "$CONFIG"; then
  echo "Fehler: $CONFIG enthält noch öffentliche Platzhalter für api_token oder ui_pass." >&2
  echo "Bitte eigene Zufallswerte setzen (z. B. mit 'openssl rand -hex 32'), bei Pull-Clients" >&2
  echo "das neue API-Token nachtragen und das Skript erneut starten. Es wurde nichts geändert." >&2
  exit 1
fi

random_hex() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

if ! id -u acmedns >/dev/null 2>&1; then
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin acmedns
fi

sudo mkdir -p /etc/acme-dns-service /var/lib/acme-dns-service
sudo chown acmedns:acmedns /var/lib/acme-dns-service
sudo chmod 0700 /var/lib/acme-dns-service

if ! sudo test -f "$CONFIG"; then
  sudo install -m 0640 -o root -g acmedns /dev/null "$CONFIG"
  # Über stdin, damit die Zufallswerte nicht in der Prozessliste stehen.
  printf 's/%s/%s/\ns/%s/%s/\n' \
    "$PLACEHOLDER_TOKEN" "$(random_hex)" "$PLACEHOLDER_PASS" "$(random_hex)" \
    | sed -f /dev/stdin config.example.json | sudo tee "$CONFIG" >/dev/null
  echo "Neu angelegt: $CONFIG (bitte noch anpassen!)"
  echo "api_token und ui_pass wurden zufällig erzeugt, Anzeige mit: sudo cat $CONFIG"
else
  echo "Vorhandene Konfiguration behalten: $CONFIG"
fi

sudo systemctl stop acme-dns-service 2>/dev/null || true
sudo install -m 0755 "$BIN_SRC" /usr/local/bin/acme-dns-service
sudo cp deploy/acme-dns-service.service /etc/systemd/system/acme-dns-service.service
sudo systemctl daemon-reload
sudo systemctl enable --now acme-dns-service

/usr/local/bin/acme-dns-service -version
sudo systemctl status --no-pager acme-dns-service

echo ""
echo "========================================================================"
echo "ERINNERUNG (SeDat-Sync auf kmbhelp):"
echo "  Falls im Dashboard eine Hauptdomain neu angelegt oder umbenannt wurde,"
echo "  muss CERT_ID in /etc/sedat/acme-sync.env exakt der ID aus dem Dashboard"
echo "  (bzw. GET /api/v1/certs, z. B. sedat-ppc-at) entsprechen – sonst liefert"
echo "  /usr/local/sbin/sync-sedat-cert.sh HTTP 404."
echo "========================================================================"
