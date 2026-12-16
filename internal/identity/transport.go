// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"slices"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/policy"
)

// LabPair generates a short-lived, individually pinned transport identity.
// These are never installed in the system trust store or used as end keys.
func LabPair(role string, now time.Time) (cert, key []byte, err error) {
	k, err := NewKey()
	if err != nil {
		return nil, nil, err
	}
	t := &x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	switch role {
	case policy.AgentName:
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		t.DNSNames = []string{role}
	case policy.IssuerName:
		t.DNSNames = []string{role}
	case "pebble":
		t.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	default:
		return nil, nil, ErrCertificate
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	key, err = KeyPEM(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key, err
}

func MutualTLS(local tls.Certificate, peerPEM []byte, server bool) (*tls.Config, error) {
	name, usage := policy.IssuerName, x509.ExtKeyUsageServerAuth
	if server {
		name, usage = policy.AgentName, x509.ExtKeyUsageClientAuth
	}
	block, rest := pem.Decode(peerPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, ErrCertificate
	}
	pin, err := x509.ParseCertificate(block.Bytes)
	if err != nil || pin.IsCA || !exactSAN(pin.Extensions, name) ||
		!slices.Equal(pin.ExtKeyUsage, []x509.ExtKeyUsage{usage}) {
		return nil, ErrCertificate
	}
	pool := x509.NewCertPool()
	pool.AddCert(pin)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		Certificates:           []tls.Certificate{local},
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.CurveID != tls.X25519MLKEM768 || len(cs.VerifiedChains) == 0 ||
				len(cs.PeerCertificates) != 1 || !bytes.Equal(cs.PeerCertificates[0].Raw, pin.Raw) {
				return ErrCertificate
			}
			return nil
		},
	}
	if server {
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, pool
	} else {
		cfg.ServerName, cfg.RootCAs = name, pool
	}
	return cfg, nil
}
