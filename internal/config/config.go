// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	EnvStaging    = "staging"
	EnvProduction = "production"

	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
)

// Placeholder credentials from config.example.json. They are public and must never be accepted.
const (
	placeholderAPIToken = "BITTE-DURCH-LANGES-ZUFALLSTOKEN-ERSETZEN"
	placeholderUIPass   = "BITTE-PASSWORT-SETZEN"
)

// Config holds the runtime configuration for acme-dns-service.
type Config struct {
	Zone                string `json:"zone"`
	NSHost              string `json:"ns_host"`
	NSIP                string `json:"ns_ip"`
	SOAEmail            string `json:"soa_email"`
	DNSListen           string `json:"dns_listen"`
	HTTPListen          string `json:"http_listen"`
	DataDir             string `json:"data_dir"`
	ACMEEnv             string `json:"acme_env"`
	ACMEEmail           string `json:"acme_email"`
	APIToken             string   `json:"api_token"`
	UIUser               string   `json:"ui_user"`
	UIPass               string   `json:"ui_pass"`
	TLSEnabled           bool     `json:"tls_enabled"`
	TLSAuto              bool     `json:"tls_auto"`
	TLSCert              string   `json:"tls_cert"`
	TLSKey               string   `json:"tls_key"`
	TLSSANs              []string `json:"tls_sans"`
	TLSRequireClientCert bool     `json:"tls_require_client_cert"`
	AllowedCIDRs         []string `json:"allowed_cidrs"`
	ProxyHMACSecret      string   `json:"proxy_hmac_secret"`
	RenewBeforeDays      int      `json:"renew_before_days"`
	CheckIntervalHours   int      `json:"check_interval_hours"`
	PropagationResolver  string   `json:"propagation_resolver"`
}

// Default returns sensible defaults for a single-host internal deployment.
func Default() Config {
	return Config{
		Zone:                "acme.brz.co.at.",
		NSHost:              "acme-dns.brz.co.at.",
		NSIP:                "185.44.54.102",
		SOAEmail:            "hostmaster.brz.co.at.",
		DNSListen:           ":53",
		HTTPListen:          "127.0.0.1:8080",
		DataDir:             "/var/lib/acme-dns-service",
		ACMEEnv:             EnvStaging,
		TLSEnabled:          false,
		TLSAuto:             true,
		RenewBeforeDays:     30,
		CheckIntervalHours:  6,
		PropagationResolver: "1.1.1.1:53",
	}
}

// Load reads the JSON configuration file and applies defaults and validation.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		var synErr *json.SyntaxError
		if errors.As(err, &synErr) {
			line, col := byteOffsetToLineCol(data, synErr.Offset)
			return cfg, fmt.Errorf("parse config %s (Zeile %d, Spalte %d): %w", path, line, col, err)
		}
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// NormalizeAndValidate ensures trailing dots on DNS names and checks required fields.
func (c *Config) NormalizeAndValidate() error {
	c.Zone = ensureDot(strings.ToLower(strings.TrimSpace(c.Zone)))
	c.NSHost = ensureDot(strings.ToLower(strings.TrimSpace(c.NSHost)))
	c.SOAEmail = ensureDot(strings.ToLower(strings.TrimSpace(c.SOAEmail)))
	c.ACMEEnv = strings.ToLower(strings.TrimSpace(c.ACMEEnv))

	if c.Zone == "." {
		return fmt.Errorf("zone must not be empty")
	}
	if c.NSHost == "." {
		return fmt.Errorf("ns_host must not be empty")
	}
	if c.SOAEmail == "." {
		c.SOAEmail = "hostmaster." + c.Zone
	}
	if c.DNSListen == "" {
		c.DNSListen = ":53"
	}
	if c.HTTPListen == "" {
		c.HTTPListen = "127.0.0.1:8080"
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir must not be empty")
	}
	if c.ACMEEnv != EnvStaging && c.ACMEEnv != EnvProduction {
		return fmt.Errorf("acme_env must be %q or %q, got %q", EnvStaging, EnvProduction, c.ACMEEnv)
	}
	if strings.TrimSpace(c.APIToken) == placeholderAPIToken {
		return fmt.Errorf("api_token enthält noch den öffentlichen Platzhalter, bitte einen eigenen Zufallswert setzen")
	}
	if strings.TrimSpace(c.UIPass) == placeholderUIPass {
		return fmt.Errorf("ui_pass enthält noch den öffentlichen Platzhalter, bitte ein eigenes Passwort setzen")
	}
	if c.RenewBeforeDays <= 0 {
		c.RenewBeforeDays = 30
	}
	if c.CheckIntervalHours <= 0 {
		c.CheckIntervalHours = 6
	}
	if c.PropagationResolver == "" {
		c.PropagationResolver = "1.1.1.1:53"
	}
	return nil
}

// DirectoryURL returns the Let's Encrypt ACME directory URL for the configured environment.
func (c Config) DirectoryURL() string {
	if c.ACMEEnv == EnvProduction {
		return LetsEncryptProductionURL
	}
	return LetsEncryptStagingURL
}

func ensureDot(s string) string {
	s = strings.TrimSuffix(s, ".")
	return s + "."
}

func byteOffsetToLineCol(data []byte, offset int64) (line, col int) {
	line, col = 1, 1
	if offset < 0 {
		return line, col
	}
	if int(offset) > len(data) {
		offset = int64(len(data))
	}
	for i := 0; i < int(offset); i++ {
		if data[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}
