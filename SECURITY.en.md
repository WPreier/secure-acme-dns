<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Language / Sprache:** [Deutsch](SECURITY.md) · **English**

# Security Notes (`acme-dns-service`)

This project is a lightweight **ACME DNS-01 service with an embedded internal Root CA for internal operation** with Let’s Encrypt.

## Operational Security Rules

- **Port 53 (UDP/TCP)** is the only port that may be exposed publicly.
- **Web UI and REST API (`http_listen`)** must remain internal only (e.g. `127.0.0.1:8080`, WireGuard/LAN, or behind an internal reverse proxy using TLS 1.3 + mTLS).
- **Secure transport & network:** When accessed over an internal network, enable `tls_enabled: true`, `tls_auto: true`, `tls_require_client_cert: true`, and a strict `allowed_cidrs` allowlist.
- **Strong credentials:** Always set `api_token`, `ui_user`/`ui_pass`, and `webhook_secret` in `/etc/acme-dns-service/config.json` to strong random values (`chmod 0640`, `root:acmedns`). The service refuses to start with the placeholders from `config.example.json`. An empty `api_token`, or empty `ui_user`/`ui_pass`, disables the respective login; the service then logs a warning to the journal at startup.
- **CSRF protection:** State-changing browser requests from foreign websites are rejected with `403` (`Sec-Fetch-Site`, falling back to `Origin`). A reverse proxy that browsers reach without HTTPS must forward the original `Host` header, otherwise the service rejects its own forms too.
- **File permissions:** `/var/lib/acme-dns-service` stores ACME account keys, the internal Root CA private key (`ca/ca.key`), and TLS private keys (`0700`, owned by `acmedns`). Never share this directory publicly or commit it to Git. If only one of `ca/ca.crt` and `ca/ca.key` is missing, the service will not start until it is restored from backup.
- **Staging first:** Always test new configurations with `"acme_env": "staging"` before switching to `"production"`.
