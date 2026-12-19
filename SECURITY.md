<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sicherheitshinweise (`acme-dns-service`)

Dieses Projekt ist ein schlanker **ACME DNS-01 Dienst für den internen Eigenbetrieb** mit Let’s Encrypt.

## Grundregeln für den Betrieb

- **Port 53 (UDP/TCP)** ist der einzige Port, der öffentlich erreichbar sein darf.
- **Webseite und REST-API (`http_listen`)** dürfen ausschließlich intern erreichbar sein (z. B. `127.0.0.1:8080`, WireGuard/Tailscale oder interner Reverse Proxy mit TLS).
- **Zugangsdaten setzen:** `api_token`, `ui_user`/`ui_pass` und `webhook_secret` in `/etc/acme-dns-service/config.json` immer auf starke Zufallswerte setzen (`chmod 0640`, `root:acmedns`).
- **Dateirechte:** `/var/lib/acme-dns-service` enthält ACME-Kontoschlüssel und private TLS-Schlüssel (`0700`, Eigentümer `acmedns`). Dieses Verzeichnis niemals öffentlich teilen oder in Git einchecken.
- **Staging zuerst:** Neue Konfigurationen immer zuerst mit `"acme_env": "staging"` testen, bevor auf `"production"` umgestellt wird.
