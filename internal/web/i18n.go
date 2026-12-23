// SPDX-License-Identifier: Apache-2.0

package web

import (
	"net/http"
	"strings"
)

// uiText holds all localized strings for the embedded Admin UI.
type uiText struct {
	LangCode              string
	PageTitle             string
	AutoRenewMeta         string
	AutoRenewDaysPrefix   string
	AutoRenewDaysSuffix   string
	BadgeProd             string
	BadgeStaging          string
	StatManaged           string
	StatValid             string
	StatError             string
	SectionCerts          string
	NoDomains             string
	ColDomain             string
	ColCNAME              string
	ColStatus             string
	ColWebhook            string
	ColActions            string
	ValidUntil            string
	Days                  string
	LastRun               string
	BtnRenew              string
	BtnCheckCNAME         string
	BtnTestWebhook        string
	BtnDelete             string
	ConfirmDeletePrefix   string
	ConfirmDeleteSuffix   string
	SectionAddDomain      string
	LblDomain             string
	PhDomain              string
	LblSANs               string
	PhSANs                string
	LblSubdomainPrefix    string
	LblSubdomainSuffix    string
	PhSubdomain           string
	LblWebhookURL         string
	PhWebhookURL          string
	LblWebhookSecret      string
	PhWebhookSecret       string
	BtnAddDomain          string
	SectionCA             string
	CAIntroPrefix         string
	CAIntroSuffix         string
	BtnDownloadCA         string
	LblCACN               string
	PhCACN                string
	LblCANames            string
	PhCANames             string
	LblCAMode             string
	OptCAServer           string
	OptCAClient           string
	OptSelfSigned         string
	LblCADays             string
	BtnGenerateCert       string
	GenFor                string
	GenSerial             string
	GenValidUntil         string
	LblFullchain          string
	LblFullchainWithCA    string
	LblPrivkey            string
	SectionLogs           string
	NoLogs                string

	// Flash & status messages
	MsgInvalidForm        string
	MsgAddError           string
	MsgDomainAddedFmt     string
	MsgDomainNotFound     string
	MsgRenewStartedFmt    string
	MsgDeleteError        string
	MsgDomainDeleted      string
	MsgWebhookError       string
	MsgWebhookOK          string
	MsgCANotInit          string
	MsgCertCreateError    string
	MsgCertCreatedFmt     string

	// Plain-text HTTP errors
	ErrCrossOrigin        string
	ErrIPNotAllowed       string
	ErrProxyHMAC          string
	ErrLoginRequired      string
	ErrCAUnavailable      string
	ErrNoCert             string
	ErrNoKey              string
}

var textDE = uiText{
	LangCode:              "de",
	PageTitle:             "ACME DNS-01 Service",
	AutoRenewMeta:         "Auto-Renew alle",
	AutoRenewDaysPrefix:   "ab <",
	AutoRenewDaysSuffix:   "Tagen",
	BadgeProd:             "LET'S ENCRYPT PRODUKTION",
	BadgeStaging:          "LET'S ENCRYPT STAGING",
	StatManaged:           "Verwaltete Domains",
	StatValid:             "Gültige Zertifikate",
	StatError:             "Mit Fehler",
	SectionCerts:          "Zertifikate",
	NoDomains:             "Noch keine Domains angelegt. Unten die erste Domain eintragen.",
	ColDomain:             "Domain",
	ColCNAME:              "DNS CNAME (einmalig setzen)",
	ColStatus:             "Status & Gültigkeit",
	ColWebhook:            "Webhook",
	ColActions:            "Aktionen",
	ValidUntil:            "Bis",
	Days:                  "Tage",
	LastRun:               "Letzter Lauf:",
	BtnRenew:              "Erneuern",
	BtnCheckCNAME:         "CNAME prüfen",
	BtnTestWebhook:        "Webhook testen",
	BtnDelete:             "Löschen",
	ConfirmDeletePrefix:   "Domain ",
	ConfirmDeleteSuffix:   " wirklich löschen?",
	SectionAddDomain:      "Neue Domain anlegen",
	LblDomain:             "Domain (z. B. app.brz.co.at oder *.app.brz.co.at)",
	PhDomain:              "app.brz.co.at",
	LblSANs:               "Zusätzliche SANs (optional, Komma-getrennt)",
	PhSANs:                "www.app.brz.co.at",
	LblSubdomainPrefix:    "CNAME-Label unter",
	LblSubdomainSuffix:    "(optional)",
	PhSubdomain:           "automatisch aus Domain",
	LblWebhookURL:         "App-Webhook-URL (optional)",
	PhWebhookURL:          "https://intern.brz.co.at/hooks/cert",
	LblWebhookSecret:      "Webhook HMAC-Secret (optional)",
	PhWebhookSecret:       "optionales Secret",
	BtnAddDomain:          "Domain anlegen",
	SectionCA:             "Interne CA & Selbstsignierte Zertifikate",
	CAIntroPrefix:         "Eingebaute Root-CA (gültig bis",
	CAIntroSuffix:         ") für interne Dienste, SeDat-mTLS oder interne Web-Apps.",
	BtnDownloadCA:         "Root-CA herunterladen (ca.crt)",
	LblCACN:               "Common Name (z. B. kmbhelp oder sedat-kmbhelp)",
	PhCACN:                "kmbhelp.kmbcloud.at",
	LblCANames:            "Hostnamen / IPs (Komma-getrennt)",
	PhCANames:             "kmbhelp.kmbcloud.at, kmbhelp, 192.168.36.55",
	LblCAMode:             "Typ",
	OptCAServer:           "Internes CA-Serverzertifikat",
	OptCAClient:           "mTLS-Client-Zertifikat (z. B. SeDat)",
	OptSelfSigned:         "Selbstsigniertes Zertifikat",
	LblCADays:             "Gültigkeit (Tage)",
	BtnGenerateCert:       "Zertifikat erzeugen",
	GenFor:                "Erzeugt für",
	GenSerial:             "Serial",
	GenValidUntil:         "gültig bis",
	LblFullchain:          "fullchain.pem (Zertifikat)",
	LblFullchainWithCA:    "fullchain.pem (Zertifikat + Root-CA)",
	LblPrivkey:            "privkey.pem (Privater Schlüssel)",
	SectionLogs:           "Letzte Ereignisse",
	NoLogs:                "Noch keine Protokolleinträge.",

	MsgInvalidForm:        "Ungültiges Formular",
	MsgAddError:           "Fehler beim Anlegen: ",
	MsgDomainAddedFmt:     "Domain %s angelegt. CNAME setzen: %s -> %s",
	MsgDomainNotFound:     "Domain nicht gefunden",
	MsgRenewStartedFmt:    "Erneuerung für %s wurde im Hintergrund gestartet.",
	MsgDeleteError:        "Löschen fehlgeschlagen: ",
	MsgDomainDeleted:      "Domain gelöscht.",
	MsgWebhookError:       "Test-Webhook fehlgeschlagen: ",
	MsgWebhookOK:          "Test-Webhook erfolgreich gesendet.",
	MsgCANotInit:          "Interne CA nicht initialisiert",
	MsgCertCreateError:    "Zertifikat konnte nicht erstellt werden: ",
	MsgCertCreatedFmt:     "Zertifikat für %s wurde erstellt (unten kopierbar).",

	ErrCrossOrigin:        "Anfrage von einer fremden Webseite abgelehnt",
	ErrIPNotAllowed:       "Zugriff von dieser IP-Adresse nicht erlaubt",
	ErrProxyHMAC:          "Ungültige Proxy-HMAC-Signatur",
	ErrLoginRequired:      "Anmeldung erforderlich",
	ErrCAUnavailable:      "Interne CA nicht verfügbar",
	ErrNoCert:             "Noch kein Zertifikat vorhanden",
	ErrNoKey:              "Noch kein Schlüssel vorhanden",
}

var textEN = uiText{
	LangCode:              "en",
	PageTitle:             "ACME DNS-01 Service",
	AutoRenewMeta:         "Auto-renew every",
	AutoRenewDaysPrefix:   "when <",
	AutoRenewDaysSuffix:   "days left",
	BadgeProd:             "LET'S ENCRYPT PRODUCTION",
	BadgeStaging:          "LET'S ENCRYPT STAGING",
	StatManaged:           "Managed Domains",
	StatValid:             "Valid Certificates",
	StatError:             "With Errors",
	SectionCerts:          "Certificates",
	NoDomains:             "No domains configured yet. Add your first domain below.",
	ColDomain:             "Domain",
	ColCNAME:              "DNS CNAME (set once)",
	ColStatus:             "Status & Validity",
	ColWebhook:            "Webhook",
	ColActions:            "Actions",
	ValidUntil:            "Until",
	Days:                  "days",
	LastRun:               "Last run:",
	BtnRenew:              "Renew",
	BtnCheckCNAME:         "Check CNAME",
	BtnTestWebhook:        "Test Webhook",
	BtnDelete:             "Delete",
	ConfirmDeletePrefix:   "Really delete domain ",
	ConfirmDeleteSuffix:   "?",
	SectionAddDomain:      "Add New Domain",
	LblDomain:             "Domain (e.g. app.brz.co.at or *.app.brz.co.at)",
	PhDomain:              "app.brz.co.at",
	LblSANs:               "Additional SANs (optional, comma-separated)",
	PhSANs:                "www.app.brz.co.at",
	LblSubdomainPrefix:    "CNAME label under",
	LblSubdomainSuffix:    "(optional)",
	PhSubdomain:           "auto-generated from domain",
	LblWebhookURL:         "App Webhook URL (optional)",
	PhWebhookURL:          "https://intern.brz.co.at/hooks/cert",
	LblWebhookSecret:      "Webhook HMAC Secret (optional)",
	PhWebhookSecret:       "optional secret",
	BtnAddDomain:          "Add Domain",
	SectionCA:             "Internal CA & Self-Signed Certificates",
	CAIntroPrefix:         "Embedded Root CA (valid until",
	CAIntroSuffix:         ") for internal services, SeDat mTLS, or internal web apps.",
	BtnDownloadCA:         "Download Root CA (ca.crt)",
	LblCACN:               "Common Name (e.g. kmbhelp or sedat-kmbhelp)",
	PhCACN:                "kmbhelp.kmbcloud.at",
	LblCANames:            "Hostnames / IPs (comma-separated)",
	PhCANames:             "kmbhelp.kmbcloud.at, kmbhelp, 192.168.36.55",
	LblCAMode:             "Type",
	OptCAServer:           "Internal CA Server Certificate",
	OptCAClient:           "mTLS Client Certificate (e.g. SeDat)",
	OptSelfSigned:         "Self-Signed Certificate",
	LblCADays:             "Validity (days)",
	BtnGenerateCert:       "Generate Certificate",
	GenFor:                "Generated for",
	GenSerial:             "Serial",
	GenValidUntil:         "valid until",
	LblFullchain:          "fullchain.pem (Certificate)",
	LblFullchainWithCA:    "fullchain.pem (Certificate + Root CA)",
	LblPrivkey:            "privkey.pem (Private Key)",
	SectionLogs:           "Recent Events",
	NoLogs:                "No log entries yet.",

	MsgInvalidForm:        "Invalid form submission",
	MsgAddError:           "Failed to add domain: ",
	MsgDomainAddedFmt:     "Domain %s added. Set CNAME: %s -> %s",
	MsgDomainNotFound:     "Domain not found",
	MsgRenewStartedFmt:    "Renewal for %s started in background.",
	MsgDeleteError:        "Delete failed: ",
	MsgDomainDeleted:      "Domain deleted.",
	MsgWebhookError:       "Test webhook failed: ",
	MsgWebhookOK:          "Test webhook sent successfully.",
	MsgCANotInit:          "Internal CA not initialized",
	MsgCertCreateError:    "Failed to generate certificate: ",
	MsgCertCreatedFmt:     "Certificate for %s generated (ready to copy below).",

	ErrCrossOrigin:        "Cross-origin request rejected",
	ErrIPNotAllowed:       "Access from this IP address is not allowed",
	ErrProxyHMAC:          "Invalid proxy HMAC signature",
	ErrLoginRequired:      "Login required",
	ErrCAUnavailable:      "Internal CA unavailable",
	ErrNoCert:             "No certificate available yet",
	ErrNoKey:              "No private key available yet",
}

func resolveLang(w http.ResponseWriter, r *http.Request) uiText {
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q == "de" || q == "en" {
		if w != nil {
			http.SetCookie(w, &http.Cookie{
				Name:     "lang",
				Value:    q,
				Path:     "/",
				MaxAge:   365 * 24 * 3600,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
		}
		if q == "en" {
			return textEN
		}
		return textDE
	}
	if c, err := r.Cookie("lang"); err == nil {
		if strings.ToLower(c.Value) == "en" {
			return textEN
		}
		if strings.ToLower(c.Value) == "de" {
			return textDE
		}
	}
	if al := strings.ToLower(r.Header.Get("Accept-Language")); strings.HasPrefix(al, "en") {
		return textEN
	}
	return textDE
}
