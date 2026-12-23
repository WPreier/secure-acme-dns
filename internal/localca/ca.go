// SPDX-License-Identifier: Apache-2.0

package localca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/i18n"
)

// IssueRequest defines parameters for issuing an internal CA-signed or self-signed certificate.
type IssueRequest struct {
	CommonName string   `json:"common_name"`
	DNSNames   []string `json:"dns_names,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	ValidDays  int      `json:"valid_days,omitempty"`
	IsClient   bool     `json:"is_client,omitempty"`
}

// IssuedCert holds the generated PEM artifacts and metadata.
type IssuedCert struct {
	CommonName   string    `json:"common_name"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPs          []string  `json:"ips,omitempty"`
	Serial       string    `json:"serial"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SelfSigned   bool      `json:"self_signed"`
	IsClient     bool      `json:"is_client"`
	CertPEM      string    `json:"cert_pem"`
	FullchainPEM string    `json:"fullchain_pem"`
	PrivkeyPEM   string    `json:"privkey_pem"`
	CAPEM        string    `json:"ca_pem,omitempty"`
}

// CA manages an embedded internal Root CA stored under dataDir/ca/.
type CA struct {
	mu       sync.RWMutex
	dir      string
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootPEM  []byte
}

// Open loads an existing internal Root CA from dataDir/ca or creates a new 10-year ECDSA P-256 CA.
func Open(dataDir string) (*CA, error) {
	dir := filepath.Join(dataDir, "ca")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ca dir: %w", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	certPEM, errC := os.ReadFile(certPath)
	keyPEM, errK := os.ReadFile(keyPath)
	if errC == nil && errK == nil {
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			return nil, fmt.Errorf("parse ca.crt: %w", err)
		}
		key, err := parseKeyPEM(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse ca.key: %w", err)
		}
		return &CA{dir: dir, rootCert: cert, rootKey: key, rootPEM: certPEM}, nil
	}
	if errC != nil && !errors.Is(errC, os.ErrNotExist) {
		return nil, fmt.Errorf("read ca.crt: %w", errC)
	}
	if errK != nil && !errors.Is(errK, os.ErrNotExist) {
		return nil, fmt.Errorf("read ca.key: %w", errK)
	}

	// Never replace half of an existing CA: a new key would invalidate every issued certificate.
	if errC == nil || errK == nil {
		present, missing := certPath, keyPath
		if errC != nil {
			present, missing = keyPath, certPath
		}
		return nil, fmt.Errorf("interne Root-CA unvollständig: %s fehlt, %s ist vorhanden; fehlende Datei aus dem Backup wiederherstellen (nur für eine neue CA beide Dateien entfernen)", missing, present)
	}

	// Generate new internal Root CA (valid 10 years).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "secure-acme-dns Internal Root CA",
			Organization: []string{"secure-acme-dns Internal"},
		},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return &CA{dir: dir, rootCert: cert, rootKey: key, rootPEM: certPEM}, nil
}

// RootCertPEM returns a copy of the internal Root CA certificate in PEM format.
func (c *CA) RootCertPEM() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := make([]byte, len(c.rootPEM))
	copy(cp, c.rootPEM)
	return cp
}

// RootCertPool returns an x509.CertPool trusting only this internal Root CA.
func (c *CA) RootCertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.rootCert)
	return pool
}

// RootNotAfter returns the expiry timestamp of the internal Root CA.
func (c *CA) RootNotAfter() time.Time { return c.rootCert.NotAfter }

// Issue signs a new server or client certificate using the internal Root CA.
func (c *CA) Issue(req IssueRequest) (IssuedCert, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return buildCert(req, c.rootCert, c.rootKey, c.rootPEM, false)
}

// GenerateSelfSigned creates a standalone self-signed certificate (not signed by the Root CA).
func GenerateSelfSigned(req IssueRequest) (IssuedCert, error) {
	return buildCert(req, nil, nil, nil, true)
}

// EnsureServerCert ensures a valid server certificate signed by this internal CA exists at dataDir/ca/server.{crt,key}.
func (c *CA) EnsureServerCert(dnsNames, ips []string) (certPath, keyPath string, err error) {
	certPath = filepath.Join(c.dir, "server.crt")
	keyPath = filepath.Join(c.dir, "server.key")

	cn := "acme-dns-service"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	if c.serverCertReusable(certPath, keyPath, cn, dnsNames, ips) {
		return certPath, keyPath, nil
	}

	issued, err := c.Issue(IssueRequest{
		CommonName: cn,
		DNSNames:   dnsNames,
		IPs:        ips,
		ValidDays:  825,
	})
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certPath, []byte(issued.FullchainPEM), 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, []byte(issued.PrivkeyPEM), 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// serverCertReusable reports whether the stored server certificate is valid for > 30 days,
// signed by the current Root CA, and covers exactly the requested names and IPs.
func (c *CA) serverCertReusable(certPath, keyPath, cn string, dnsNames, ips []string) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Until(cert.NotAfter) <= 30*24*time.Hour || cert.CheckSignatureFrom(c.rootCert) != nil {
		return false
	}
	wantDNS, _, wantIPs, err := normalizeSANs(cn, dnsNames, ips)
	if err != nil {
		return false
	}
	haveIPs := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		haveIPs = append(haveIPs, ip.String())
	}
	return sameElements(cert.DNSNames, wantDNS) && sameElements(haveIPs, wantIPs)
}

func sameElements(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func buildCert(req IssueRequest, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, caPEM []byte, selfSigned bool) (IssuedCert, error) {
	dnsList, ipList, ipStrs, err := normalizeSANs(req.CommonName, req.DNSNames, req.IPs)
	if err != nil {
		return IssuedCert{}, err
	}
	cn := strings.TrimSpace(req.CommonName)
	if cn == "" {
		if len(dnsList) > 0 {
			cn = dnsList[0]
		} else if len(ipStrs) > 0 {
			cn = ipStrs[0]
		} else {
			return IssuedCert{}, i18n.Errorf("common_name, dns_names oder ips muss angegeben werden", "common_name, dns_names, or ips is required")
		}
	}
	days := req.ValidDays
	if days <= 0 {
		days = 365
	}
	if days > 3650 {
		days = 3650
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return IssuedCert{}, fmt.Errorf("generate key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return IssuedCert{}, err
	}

	now := time.Now().UTC().Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour)

	ekus := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if req.IsClient {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"secure-acme-dns Internal"},
		},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           ekus,
		BasicConstraintsValid: true,
		DNSNames:              dnsList,
		IPAddresses:           ipList,
	}

	signerCert := parent
	signerKey := parentKey
	if selfSigned {
		signerCert = tmpl
		signerKey = key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return IssuedCert{}, fmt.Errorf("create certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return IssuedCert{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	fullchain := string(certPEM)
	caStr := ""
	if !selfSigned && len(caPEM) > 0 {
		caStr = string(caPEM)
		fullchain = string(certPEM) + caStr
	}

	return IssuedCert{
		CommonName:   cn,
		DNSNames:     dnsList,
		IPs:          ipStrs,
		Serial:       fmt.Sprintf("%X", serial),
		NotBefore:    now,
		NotAfter:     notAfter,
		SelfSigned:   selfSigned,
		IsClient:     req.IsClient,
		CertPEM:      string(certPEM),
		FullchainPEM: fullchain,
		PrivkeyPEM:   string(keyPEM),
		CAPEM:        caStr,
	}, nil
}

func normalizeSANs(cn string, dnsNames, ips []string) ([]string, []net.IP, []string, error) {
	seenDNS := make(map[string]bool)
	seenIP := make(map[string]bool)
	var outDNS []string
	var outIPs []net.IP
	var outIPStrs []string

	addToken := func(tok string) {
		tok = strings.TrimSuffix(strings.TrimSpace(tok), ".")
		if tok == "" {
			return
		}
		if ip := net.ParseIP(tok); ip != nil {
			s := ip.String()
			if !seenIP[s] {
				seenIP[s] = true
				outIPs = append(outIPs, ip)
				outIPStrs = append(outIPStrs, s)
			}
			return
		}
		low := strings.ToLower(tok)
		if !seenDNS[low] {
			seenDNS[low] = true
			outDNS = append(outDNS, low)
		}
	}

	// If CN looks like a hostname or IP and no SANs were passed, include it as SAN too.
	if len(dnsNames) == 0 && len(ips) == 0 && cn != "" && !strings.Contains(cn, " ") {
		addToken(cn)
	}
	for _, d := range dnsNames {
		addToken(d)
	}
	for _, rawIP := range ips {
		rawIP = strings.TrimSpace(rawIP)
		if rawIP == "" {
			continue
		}
		ip := net.ParseIP(rawIP)
		if ip == nil {
			return nil, nil, nil, i18n.Errorf("ungültige IP-Adresse: %q", "invalid IP address: %q", rawIP)
		}
		addToken(ip.String())
	}
	return outDNS, outIPs, outIPStrs, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
