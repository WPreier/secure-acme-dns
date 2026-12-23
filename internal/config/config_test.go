// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"zone": "ACME.BRZ.CO.AT",
		"ns_host": "acme-dns.brz.co.at",
		"data_dir": "/tmp/acme-test",
		"acme_env": "production"
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Zone != "acme.brz.co.at." || cfg.NSHost != "acme-dns.brz.co.at." {
		t.Fatalf("expected normalized FQDNs, got zone=%q ns=%q", cfg.Zone, cfg.NSHost)
	}
	if cfg.DirectoryURL() != LetsEncryptProductionURL {
		t.Fatalf("unexpected directory URL: %s", cfg.DirectoryURL())
	}

	cfg.ACMEEnv = "pebble"
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for invalid acme_env")
	}
}

func TestLoadRejectsExampleCredentials(t *testing.T) {
	data, err := os.ReadFile("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func(content string) error {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		return err
	}

	content := string(data)
	if err := load(content); err == nil || !strings.Contains(err.Error(), "api_token") {
		t.Fatalf("expected api_token placeholder error, got %v", err)
	}
	content = strings.Replace(content, placeholderAPIToken, "own-token", 1)
	if err := load(content); err == nil || !strings.Contains(err.Error(), "ui_pass") {
		t.Fatalf("expected ui_pass placeholder error, got %v", err)
	}
	content = strings.Replace(content, placeholderUIPass, "own-password", 1)
	if err := load(content); err != nil {
		t.Fatalf("expected own credentials to be accepted, got %v", err)
	}
}
