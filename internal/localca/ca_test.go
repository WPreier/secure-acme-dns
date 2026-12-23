// SPDX-License-Identifier: Apache-2.0

package localca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestInternalCAAndSelfSigned(t *testing.T) {
	dir := t.TempDir()
	ca, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.RootCertPEM()) == 0 {
		t.Fatal("empty root CA PEM")
	}

	// Re-open must load same CA
	ca2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca.RootCertPEM()) != string(ca2.RootCertPEM()) {
		t.Fatal("reopened CA mismatch")
	}

	// Issue server cert for kmbhelp + IP
	srvCert, err := ca.Issue(IssueRequest{
		CommonName: "kmbhelp.kmbcloud.at",
		DNSNames:   []string{"kmbhelp.kmbcloud.at", "kmbhelp"},
		IPs:        []string{"192.168.36.55"},
		ValidDays:  365,
	})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(srvCert.CertPEM))
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{
		Roots:   ca.RootCertPool(),
		DNSName: "kmbhelp.kmbcloud.at",
	}); err != nil {
		t.Fatalf("server cert verify failed: %v", err)
	}

	// Issue mTLS client cert for sedat
	cliCert, err := ca.Issue(IssueRequest{
		CommonName: "sedat-kmbhelp",
		IsClient:   true,
		ValidDays:  365,
	})
	if err != nil {
		t.Fatal(err)
	}
	blockC, _ := pem.Decode([]byte(cliCert.CertPEM))
	parsedC, err := x509.ParseCertificate(blockC.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsedC.Verify(x509.VerifyOptions{
		Roots:     ca.RootCertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("client cert verify failed: %v", err)
	}

	// Generate standalone self-signed cert
	selfCert, err := GenerateSelfSigned(IssueRequest{
		CommonName: "tesla.local",
		IPs:        []string{"192.168.36.99"},
		ValidDays:  365,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !selfCert.SelfSigned || selfCert.CertPEM == "" || selfCert.PrivkeyPEM == "" {
		t.Fatalf("unexpected self-signed cert: %+v", selfCert)
	}
}

func TestOpenRefusesIncompleteCA(t *testing.T) {
	for missing, remaining := range map[string]string{"ca.crt": "ca.key", "ca.key": "ca.crt"} {
		t.Run(missing+" missing", func(t *testing.T) {
			dir := t.TempDir()
			if _, err := Open(dir); err != nil {
				t.Fatal(err)
			}
			remainingPath := filepath.Join(dir, "ca", remaining)
			before, err := os.ReadFile(remainingPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "ca", missing)); err != nil {
				t.Fatal(err)
			}

			if _, err := Open(dir); err == nil {
				t.Fatal("expected error for incomplete CA")
			}
			after, err := os.ReadFile(remainingPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatalf("%s was overwritten", remaining)
			}
			if _, err := os.Stat(filepath.Join(dir, "ca", missing)); !os.IsNotExist(err) {
				t.Fatalf("%s was recreated: %v", missing, err)
			}
		})
	}
}
