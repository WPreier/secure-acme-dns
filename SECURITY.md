<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Sprache / Language:** **Deutsch** · [English](SECURITY.en.md)

# Sicherheitshinweise (`acme-dns-service`)

Dieses Projekt ist ein schlanker **ACME DNS-01 Dienst mit eingebauter interner Root-CA für den internen Eigenbetrieb** mit Let’s Encrypt.

## Grundregeln für den Betrieb

- **Port 53 (UDP/TCP)** ist der einzige Port, der öffentlich erreichbar sein darf.
- **Webseite und REST-API (`http_listen`)** dürfen ausschließlich intern erreichbar sein (z. B. `127.0.0.1:8080`, WireGuard/LAN oder hinter einem internen Reverse Proxy mit TLS 1.3 + mTLS).
- **Transport & Netzwerk absichern:** Für den Zugriff über ein internes Netz `tls_enabled: true`, `tls_auto: true`, `tls_require_client_cert: true` und eine restriktive `allowed_cidrs`-Liste aktivieren.
- **Zugangsdaten setzen:** `api_token`, `ui_user`/`ui_pass` und `webhook_secret` in `/etc/acme-dns-service/config.json` immer auf starke Zufallswerte setzen (`chmod 0640`, `root:acmedns`). Mit den Platzhaltern aus `config.example.json` startet der Dienst nicht. Ein leerer `api_token` oder leere `ui_user`/`ui_pass` schalten die jeweilige Anmeldung ab, der Dienst warnt dann beim Start im Journal.
- **CSRF-Schutz:** Schreibende Browser-Anfragen fremder Webseiten werden mit `403` abgelehnt (`Sec-Fetch-Site`, ersatzweise `Origin`). Ein Reverse Proxy, den Browser ohne HTTPS ansprechen, muss den ursprünglichen `Host`-Header weitergeben, sonst werden auch eigene Formulare abgelehnt.
- **Dateirechte:** `/var/lib/acme-dns-service` enthält ACME-Kontoschlüssel, den privaten Schlüssel der internen Root-CA (`ca/ca.key`) und private TLS-Schlüssel (`0700`, Eigentümer `acmedns`). Dieses Verzeichnis niemals öffentlich teilen oder in Git einchecken. Fehlt nur eine der Dateien `ca/ca.crt` und `ca/ca.key`, startet der Dienst nicht, bis sie aus dem Backup wiederhergestellt ist.
- **Staging zuerst:** Neue Konfigurationen immer zuerst mit `"acme_env": "staging"` testen, bevor auf `"production"` umgestellt wird.
