#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Schnelle Installation / Update von acme-dns-service auf Debian 13 (z. B. acme-dns.brz.co.at)
set -euo pipefail

BIN_SRC="${1:-bin/acme-dns-service-linux-amd64}"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Fehler: Binary $BIN_SRC nicht gefunden. Zuerst 'make build-linux' ausführen." >&2
  exit 1
fi

if ! id -u acmedns >/dev/null 2>&1; then
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin acmedns
fi

sudo mkdir -p /etc/acme-dns-service /var/lib/acme-dns-service
sudo chown acmedns:acmedns /var/lib/acme-dns-service
sudo chmod 0700 /var/lib/acme-dns-service

if [[ ! -f /etc/acme-dns-service/config.json ]]; then
  sudo cp config.example.json /etc/acme-dns-service/config.json
  sudo chown root:acmedns /etc/acme-dns-service/config.json
  sudo chmod 0640 /etc/acme-dns-service/config.json
  echo "Neu angelegt: /etc/acme-dns-service/config.json (bitte noch anpassen!)"
else
  echo "Vorhandene Konfiguration behalten: /etc/acme-dns-service/config.json"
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
