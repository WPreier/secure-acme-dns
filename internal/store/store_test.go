// SPDX-License-Identifier: Apache-2.0

package store

import (
	"testing"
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

	st.Log("INFO", rec.Domain, "Testlog")

	// Re-open from disk and verify persistence
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.Get(rec.ID)
	if err != nil || got.Domain != "app1.brz.co.at" {
		t.Fatalf("reloaded record mismatch: %+v %v", got, err)
	}
	if len(st2.Logs()) != 1 || st2.Logs()[0].Message != "Testlog" {
		t.Fatalf("reloaded logs mismatch: %+v", st2.Logs())
	}
}
