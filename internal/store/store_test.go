// SPDX-License-Identifier: Apache-2.0

package store

import (
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/i18n"
)

func TestStorePersistenceAndCertFiles(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	rec, err := st.Add(DomainRecord{
		Domain:     "app1.brz.co.at",
		WebhookURL: "http://127.0.0.1:9000/hook",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != "app1-brz-co-at" || rec.Subdomain != "app1-brz-co-at" {
		t.Fatalf("unexpected slug: id=%q sub=%q", rec.ID, rec.Subdomain)
	}

	if err := st.SaveCertFiles(rec.ID, []byte("CERT"), []byte("KEY")); err != nil {
		t.Fatal(err)
	}
	chain, key, err := st.ReadCertFiles(rec.ID)
	if err != nil || string(chain) != "CERT" || string(key) != "KEY" {
		t.Fatalf("unexpected cert files: %q %q %v", chain, key, err)
	}

	st.Log("INFO", rec.Domain, i18n.Text{DE: "Testlog", EN: "Test log"})

	// Re-open from disk and verify persistence
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.Get(rec.ID)
	if err != nil || got.Domain != "app1.brz.co.at" {
		t.Fatalf("reloaded record mismatch: %+v %v", got, err)
	}
	if len(st2.Logs()) != 1 || st2.Logs()[0].Text() != (i18n.Text{DE: "Testlog", EN: "Test log"}) {
		t.Fatalf("reloaded logs mismatch: %+v", st2.Logs())
	}
}

func TestOpenResetsInterruptedRenewal(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	want := map[string]string{"new.example": "pending", "running.example": "valid", "expired.example": "pending", "failed.example": "error"}
	for domain := range want {
		rec, err := st.Add(DomainRecord{Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Update(rec.ID, func(d *DomainRecord) {
			d.Status = "renewing"
			switch domain {
			case "running.example":
				d.NotAfter = now.Add(24 * time.Hour)
			case "expired.example":
				d.NotAfter = now.Add(-24 * time.Hour)
			case "failed.example":
				d.Status = "error"
			}
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Open twice: the reset must also be persisted, not only applied in memory.
	for range 2 {
		if st, err = Open(dir); err != nil {
			t.Fatal(err)
		}
	}
	for domain, status := range want {
		rec, err := st.Get(MakeSlug(domain))
		if err != nil || rec.Status != status {
			t.Errorf("%s: status = %q (%v), want %q", domain, rec.Status, err, status)
		}
	}
	if got := len(st.Logs()); got != 3 {
		t.Errorf("log entries = %d, want 3", got)
	}
}
