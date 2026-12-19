// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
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
