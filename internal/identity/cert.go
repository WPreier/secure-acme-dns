// SPDX-License-Identifier: Apache-2.0

// Package identity binds a single synthetic DNS name to a P-384 key.
package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

var ErrCertificate = errors.New("certificate binding rejected")

func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
}

func KeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func NewRequest(name string) (keyPEM, csr []byte, err error) {
	key, err := NewKey()
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = KeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{name},
	}, key)
	return keyPEM, csr, err
}

// Compare the actual GeneralNames encoding too: x509 intentionally ignores
// some SAN alternatives, so just checking DNSNames would not be sufficient.
func exactSAN(exts []pkix.Extension, name string) bool {
	expected, err := asn1.Marshal([]asn1.RawValue{{Class: 2, Tag: 2, Bytes: []byte(name)}})
	if err != nil {
		return false
	}
	for _, ext := range exts {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return bytes.Equal(ext.Value, expected)
		}
	}
	return false
}

func VerifyCSR(der []byte, name string) (*ecdsa.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.Version != 0 || csr.SignatureAlgorithm != x509.ECDSAWithSHA384 ||
		!bytes.Equal(csr.RawSubject, []byte{0x30, 0}) || len(csr.Extensions) != 1 ||
		!exactSAN(csr.Extensions, name) {
		return nil, ErrCertificate
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() || csr.CheckSignature() != nil {
		return nil, ErrCertificate
	}
	return pub, nil
}

func VerifyChain(chain []byte, roots *x509.CertPool, pub *ecdsa.PublicKey, name string, now time.Time) (*x509.Certificate, error) {
	if roots == nil || pub == nil || pub.Curve != elliptic.P384() || now.IsZero() {
		return nil, ErrCertificate
	}
	var leaf *x509.Certificate
	var supplied []*x509.Certificate
	intermediates := x509.NewCertPool()
	for len(bytes.TrimSpace(chain)) > 0 {
		if !bytes.HasPrefix(bytes.TrimSpace(chain), []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrCertificate
		}
		block, rest := pem.Decode(chain)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(supplied) >= 4 ||
			!bytes.Equal(bytes.TrimSpace(chain[:len(chain)-len(rest)]), bytes.TrimSpace(pem.EncodeToMemory(block))) {
			return nil, ErrCertificate
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrCertificate
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		supplied = append(supplied, cert)
		chain = rest
	}
	if leaf == nil || leaf.IsCA || !now.Before(leaf.NotAfter) || !pub.Equal(leaf.PublicKey) ||
		!exactSAN(leaf.Extensions, name) || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(leaf.UnknownExtKeyUsage) != 0 || (leaf.Subject.CommonName != "" && leaf.Subject.CommonName != name) {
		return nil, ErrCertificate
	}
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: name, CurrentTime: now,
	})
	// Expect the exact leaf and ordered intermediates, without the root or
	// unrelated PEM blocks. Building some path through the bag is insufficient.
	if err != nil || len(paths) != 1 || len(paths[0]) != len(supplied)+1 {
		return nil, ErrCertificate
	}
	for i, cert := range supplied {
		if !cert.Equal(paths[0][i]) {
			return nil, ErrCertificate
		}
	}
	return leaf, nil
}

func Fingerprint(der []byte) string { return fmt.Sprintf("%x", sha256.Sum256(der)) }

// Due is the fallback for this lab without ARI. Never derive validity from
// the profile label, the install time or a hard-coded CA lifetime.
func Due(leaf *x509.Certificate) time.Time {
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if lifetime < 10*24*time.Hour {
		return leaf.NotBefore.Add(lifetime / 2)
	}
	return leaf.NotBefore.Add(lifetime / 3 * 2)
}
