<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
-->

# Changelog

> **Language / Sprache:** [Deutsch](CHANGELOG.md) · **English**  
> **Authors / Maintenance:** Wolfgang Preier (Developer / Project Lead) & **Antigravity** (AI Co-Author, not a maintainer)

All notable changes to **secure-acme-dns** are documented following [SemVer 2.0.0](https://semver.org/).

## [0.1.1] - 2026-12-23

### Security
- **Public placeholders rejected:** The service no longer starts while `api_token` or `ui_pass` still contains the placeholder from `config.example.json`. Empty credentials remain allowed but are logged as a warning at startup.
- **Install script:** Generates random values for `api_token` and `ui_pass` on a fresh install. When updating a config that still contains placeholders, it aborts before stopping the running service.
- **CSRF protection:** State-changing requests from foreign websites to the web UI and REST API are rejected with `403`. Non-browser API clients are not affected.

### Fixed
- **Root CA:** If only `ca.crt` or only `ca.key` is missing, the service reports an error instead of overwriting the remaining file with a new CA.
- **Version:** The binary reads its version from `VERSION` and no longer reports `0.0.14`.
- **CI:** Fixed a data race in the `TestCheckCNAMEVerifiesAllSANs` test. `make test-race` runs the same check as CI locally.
- **Server certificate:** Changes to `tls_sans`, `ns_host`, or `ns_ip` take effect on the next restart. Previously the old certificate stayed in use until it had less than 30 days left.
- **Stuck status:** A `renewing` status left behind by a crash is reset to `valid` or `pending` at startup and logged.
- **English UI:** Events, webhook status, and error messages appear in the selected language. The API additionally returns `last_error_en`, `last_webhook_status_en`, and `message_en`. Older entries and the systemd journal remain German.
- **PEM download docs:** `404` is only returned until a certificate has been issued for the first time, not for every status other than `valid`.

### Removed
- Superseded planning and lab documents under `docs/archiv/`. They remain available in the Git history.

## [0.1.0] - 2026-12-21

### Milestone (Minor Release)
- **Bilingual Admin Web UI (German / English toggle):** Added a header language switch (`DE | EN`) with cookie persistence (`lang`) and `Accept-Language` fallback; all UI labels and flash messages are localized in both languages (`internal/web/i18n.go`).
- **Complete English documentation (both languages maintained):** Added English editions of all active documents ([README.en.md](README.en.md), [docs/concept.en.md](docs/concept.en.md), [SECURITY.en.md](SECURITY.en.md), [CHANGELOG.en.md](CHANGELOG.en.md)) and cross-checked them for full parity with the German originals ([README.md](README.md), [docs/konzept.md](docs/konzept.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)).
- **Full documentation audit:** Updated and verified version references, component table (`internal/localca`, TLS 1.3/mTLS, multi-SAN CNAME check, 1-second TXT TTL), `brz.co.at` defaults, and SeDat sync guidance.

## [0.0.19] - 2026-12-20

### Documented & Improved
- **Documentation (`README.md`, `docs/konzept.md`):** Added SeDat integration section (`sync-sedat-cert.sh`), `CERT_ID` verification via `GET /api/v1/certs`, and `HTTP 404` troubleshooting.
- **Update reminder (`deploy/install-debian13.sh`):** Automatically prints a reminder on every update to keep `CERT_ID` in `/etc/sedat/acme-sync.env` in sync with the dashboard ID (and updated header comment from `wmd.at` to `brz.co.at`).

## [0.0.18] - 2026-12-20

### Fixed
- **DNS-01 secondary validation cache on shared CNAME labels:** Lowered TXT TTL and SOA minimum TTL from `10 s` to `1 s` and added a `2 s` pause between sequential SAN validations so Let’s Encrypt secondary validators do not read the previous domain's cached TXT record.

## [0.0.17] - 2026-12-20

### Fixed & Improved
- **Large multi-SAN certificates (10+ domains on one CNAME label):**
  - DNS-01 challenges are now published, validated, and removed one authorization at a time so the shared CNAME label never overflows 512-byte UDP responses.
  - `waitForDNS` now uses EDNS0 (4096 bytes) + automatic TCP fallback with a 10 s best-effort wait per domain instead of 45 s.
  - Increased overall issuance/renewal timeout from 3 to 10 minutes.

## [0.0.16] - 2026-12-20

### Fixed
- **`CheckCNAME` now verifies all SANs:** Previously checked only the primary domain (`rec.Domain`) and falsely reported *OK* when an additional SAN CNAME was missing or pointed to the wrong target. Now verifies every `_acme-challenge.*` record and reports per-SAN mismatches.

## [0.0.15] - 2026-12-19

### Changed
- Switched default validation zone, nameserver host, SOA email, example config, tests, and active docs from `wmd.at` to `brz.co.at` (`acme.brz.co.at.` / `acme-dns.brz.co.at.`).

## [0.0.14] - 2026-12-19

### Improved
- **More detailed systemd journal logging:**
  - JSON syntax errors in `config.json` now report exact **line and column**.
  - HTTP/HTTPS access and block logs include remote IP, status code, duration, mTLS client CN, and rejection reason (`ip_not_in_allowed_cidrs`, `invalid_proxy_hmac`).
  - DNS-01 logs TXT publish/remove events and answered TXT challenge queries.
  - All internal events (`store.Log`) are mirrored directly to stdout/journal.

## [0.0.13] - 2026-12-19

### Added
- **Embedded internal Root CA & self-signed certificates (`internal/localca`):** Automatically creates a persistent 10-year ECDSA P-256 Root CA (`ca.crt` / `ca.key`) under `data_dir/ca/` for internal services and SeDat mTLS.
- **CA & Self-Signed endpoints (API & Web UI):** `GET /api/v1/ca/root.crt`, `POST /api/v1/ca/issue` (server or mTLS client certs with DNS/IP SANs), `POST /api/v1/ca/selfsigned`, plus the *“Internal CA & Self-Signed Certificates”* dashboard card.
- **Native HTTPS (TLS 1.3), mTLS, IP allowlist & Proxy HMAC:** `tls_enabled`, `tls_auto`, `tls_require_client_cert`, `allowed_cidrs`, and optional `proxy_hmac_secret` (`X-Proxy-Time` + `X-Proxy-Signature`).

## [0.0.12] - 2026-12-19

### Added
- `-version` flag (`acme-dns-service -version`).
- `PUT /api/v1/certs/{id}` to update `webhook_url` and `webhook_secret` without deleting the certificate.
- Automatic 5-second UI refresh while renewals are in progress, plus full multi-SAN CNAME display.
- One-command Debian 13 installer [deploy/install-debian13.sh](deploy/install-debian13.sh).
- Unit tests for `internal/config` and `internal/acmeclient` (all internal packages covered).

## [0.0.11] - 2026-12-19

### Rebuilt
- Replaced the earlier Pebble/compliance lab (`0.0.1`–`0.0.9`, archived in [docs/archiv/](https://github.com/WPreier/secure-acme-dns/tree/827d5dd57682a5268c0716fdba7cf5f6d2500ed6/docs/archiv)) with the streamlined, single-binary **acme-dns-service** for purely internal Let’s Encrypt DNS-01 operation (`github.com/miekg/dns` + `golang.org/x/crypto/acme`).
