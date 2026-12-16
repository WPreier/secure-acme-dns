// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/policy"
)

func TestCSROnlyAssignedName(t *testing.T) {
	name := "nginx.lab.test"
	_, valid, err := NewRequest(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCSR(valid, name); err != nil {
		t.Fatal(err)
	}
	valid[len(valid)-1] ^= 1
	if _, err := VerifyCSR(valid, name); err == nil {
		t.Fatal("invalid signature")
	}
	for _, r := range []x509.CertificateRequest{
		{DNSNames: []string{name, "other.test"}},
		{DNSNames: []string{"*.lab.test"}},
		{DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}},
		{DNSNames: []string{name}, Subject: pkix.Name{CommonName: "other.test"}},
		{DNSNames: []string{name}, ExtraExtensions: []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: []byte("x")}}},
	} {
		k, _ := NewKey()
		data, err := x509.CreateCertificateRequest(rand.Reader, &r, k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyCSR(data, name); err == nil {
			t.Fatal("unapproved CSR accepted")
		}
	}
	weak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	data, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, weak)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCSR(data, name); err == nil {
		t.Fatal("wrong curve")
	}
}

func TestMutualTLS(t *testing.T) {
	now := time.Now()
	makePair := func(name string, at time.Time) ([]byte, tls.Certificate) {
		c, k, err := LabPair(name, at)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(err)
		}
		return c, pair
	}
	server, srv := makePair(policy.IssuerName, now)
	agent, authorized := makePair(policy.AgentName, now)
	_, other := makePair(policy.AgentName, now)
	expired, old := makePair(policy.AgentName, now.Add(-48*time.Hour))
	for _, tc := range []struct {
		pin    []byte
		pair   tls.Certificate
		accept bool
	}{{agent, authorized, true}, {agent, other, false}, {expired, old, false}} {
		sc, err := MutualTLS(srv, tc.pin, true)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := MutualTLS(tc.pair, server, false)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		a.SetDeadline(now.Add(3 * time.Second))
		b.SetDeadline(now.Add(3 * time.Second))
		done := make(chan error, 1)
		go func() { done <- tls.Server(a, sc).Handshake(); a.Close() }()
		client := tls.Client(b, cc)
		clientErr := client.Handshake()
		b.Close()
		serverErr := <-done
		if (serverErr == nil && clientErr == nil) != tc.accept {
			t.Fatalf("server %v, client %v", serverErr, clientErr)
		}
		if tc.accept && client.ConnectionState().CurveID != tls.X25519MLKEM768 {
			t.Fatal("unexpected KEX")
		}
	}
}

func TestRenewalFallback(t *testing.T) {
	start := time.Unix(0, 0)
	for hours, due := range map[int]int{2160: 1440, 1536: 1024, 1080: 720, 240: 160, 160: 80} {
		c := &x509.Certificate{NotBefore: start, NotAfter: start.Add(time.Duration(hours) * time.Hour)}
		if Due(c).Sub(start) != time.Duration(due)*time.Hour {
			t.Errorf("unexpected deadline for %dh", hours)
		}
	}
}
