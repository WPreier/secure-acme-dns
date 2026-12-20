// SPDX-License-Identifier: Apache-2.0

package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"

	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/dns01"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

// Manager handles Let's Encrypt DNS-01 issuance, auto-renewal, CNAME checks, and webhooks.
type Manager struct {
	cfg      config.Config
	store    *store.Store
	dns      *dns01.Server
	webhooks *webhook.Sender

	clientMu sync.Mutex
	client   *acme.Client

	inFlightMu sync.Mutex
	inFlight   map[string]bool
}

// NewManager creates a new ACME certificate manager.
func NewManager(cfg config.Config, st *store.Store, dnsSrv *dns01.Server, wh *webhook.Sender) *Manager {
	return &Manager{
		cfg:      cfg,
		store:    st,
		dns:      dnsSrv,
		webhooks: wh,
		inFlight: make(map[string]bool),
	}
}

// ChallengeTarget returns the delegated FQDN for a domain's subdomain label.
func (m *Manager) ChallengeTarget(subdomain string) string {
	return dns.Fqdn(strings.ToLower(subdomain) + "." + strings.TrimSuffix(m.cfg.Zone, "."))
}

// ChallengeRecordName returns the _acme-challenge.<domain> name for a domain.
func ChallengeRecordName(domain string) string {
	d := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(domain, ".")), "*.")
	return dns.Fqdn("_acme-challenge." + d)
}

func (m *Manager) getClient(ctx context.Context) (*acme.Client, error) {
	m.clientMu.Lock()
	defer m.clientMu.Unlock()
	if m.client != nil {
		return m.client, nil
	}

	keyPath := filepath.Join(m.store.DataDir(), fmt.Sprintf("account-%s.key", m.cfg.ACMEEnv))
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("acme account key: %w", err)
	}

	c := &acme.Client{
		Key:          key,
		DirectoryURL: m.cfg.DirectoryURL(),
		UserAgent:    "acme-dns-service/1.0",
	}

	acct := &acme.Account{}
	if m.cfg.ACMEEmail != "" {
		acct.Contact = []string{"mailto:" + m.cfg.ACMEEmail}
	}
	if _, err := c.Register(ctx, acct, acme.AcceptTOS); err != nil {
		if !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return nil, fmt.Errorf("register acme account (%s): %w", m.cfg.ACMEEnv, err)
		}
	}

	m.client = c
	return c, nil
}

// IssueOrRenew issues or renews the certificate for domainID via Let's Encrypt DNS-01.
func (m *Manager) IssueOrRenew(ctx context.Context, domainID string) error {
	rec, err := m.store.Get(domainID)
	if err != nil {
		return err
	}

	m.inFlightMu.Lock()
	if m.inFlight[domainID] {
		m.inFlightMu.Unlock()
		return fmt.Errorf("Erneuerung für %s läuft bereits", rec.Domain)
	}
	m.inFlight[domainID] = true
	m.inFlightMu.Unlock()
	defer func() {
		m.inFlightMu.Lock()
		delete(m.inFlight, domainID)
		m.inFlightMu.Unlock()
	}()

	_ = m.store.Update(domainID, func(d *store.DomainRecord) {
		d.Status = "renewing"
		d.LastError = ""
	})
	m.store.Log("INFO", rec.Domain, fmt.Sprintf("Starte DNS-01 Ausstellung (%s)", m.cfg.ACMEEnv))

	err = m.runOrder(ctx, rec)
	if err != nil {
		_ = m.store.Update(domainID, func(d *store.DomainRecord) {
			d.Status = "error"
			d.LastError = err.Error()
		})
		m.store.Log("ERROR", rec.Domain, fmt.Sprintf("Fehler: %v", err))
		return err
	}
	return nil
}

func (m *Manager) runOrder(ctx context.Context, rec store.DomainRecord) error {
	client, err := m.getClient(ctx)
	if err != nil {
		return err
	}

	names := rec.AllNames()
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return fmt.Errorf("ACME AuthorizeOrder: %w", err)
	}

	targetFQDN := m.ChallengeTarget(rec.Subdomain)

	// Process each pending authorization sequentially so a single shared CNAME target
	// (e.g. kh.acme.brz.co.at.) only holds one small TXT record at a time (avoids >512B UDP truncation
	// and resolver cache noise on large multi-SAN orders).
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("ACME GetAuthorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var dnsChal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				dnsChal = ch
				break
			}
		}
		if dnsChal == nil {
			return fmt.Errorf("keine dns-01 Challenge für %s erhalten", authz.Identifier.Value)
		}
		txtVal, err := client.DNS01ChallengeRecord(dnsChal.Token)
		if err != nil {
			return fmt.Errorf("DNS01ChallengeRecord: %w", err)
		}
		if err := m.dns.AddTXT(targetFQDN, txtVal); err != nil {
			return fmt.Errorf("TXT setzen: %w", err)
		}

		m.store.Log("INFO", rec.Domain, fmt.Sprintf("TXT für %s veröffentlicht unter %s", authz.Identifier.Value, targetFQDN))
		if err := m.waitForDNS(ctx, ChallengeRecordName(authz.Identifier.Value), txtVal, 10*time.Second); err != nil {
			m.store.Log("WARN", rec.Domain, fmt.Sprintf("Externe DNS-Vorprüfung für %s unvollständig (%v), versuche Let's Encrypt direkt", authz.Identifier.Value, err))
		}
		_, acceptErr := client.Accept(ctx, dnsChal)
		if acceptErr != nil {
			m.dns.RemoveTXT(targetFQDN, txtVal)
			return fmt.Errorf("ACME Accept (%s): %w", authz.Identifier.Value, acceptErr)
		}
		_, waitErr := client.WaitAuthorization(ctx, authzURL)
		m.dns.RemoveTXT(targetFQDN, txtVal)
		if waitErr != nil {
			return fmt.Errorf("ACME WaitAuthorization (%s): %w", authz.Identifier.Value, waitErr)
		}
		// Let any 1-second TXT cache on Let's Encrypt's multi-perspective validators expire
		// before publishing the next domain's TXT on the same CNAME target.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}

	// Generate fresh ECDSA P-256 key & CSR.
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("Schlüssel erzeugen: %w", err)
	}
	csrTemplate := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: names[0]},
		DNSNames: names,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, certKey)
	if err != nil {
		return fmt.Errorf("CSR erzeugen: %w", err)
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return fmt.Errorf("ACME WaitOrder: %w", err)
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("ACME CreateOrderCert: %w", err)
	}
	if len(derChain) == 0 {
		return fmt.Errorf("leere Zertifikatskette von Let's Encrypt erhalten")
	}

	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		return fmt.Errorf("Zertifikat parsen: %w", err)
	}

	var chainPEM []byte
	for _, der := range derChain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return fmt.Errorf("Schlüssel kodieren: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := m.store.SaveCertFiles(rec.ID, chainPEM, keyPEM); err != nil {
		return fmt.Errorf("Zertifikatsdateien speichern: %w", err)
	}

	now := time.Now().UTC()
	serialHex := fmt.Sprintf("%X", leaf.SerialNumber)
	issuerCN := leaf.Issuer.CommonName

	_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
		d.Status = "valid"
		d.NotBefore = leaf.NotBefore.UTC()
		d.NotAfter = leaf.NotAfter.UTC()
		d.Serial = serialHex
		d.Issuer = issuerCN
		d.LastRenewedAt = now
		d.LastError = ""
	})
	m.store.Log("INFO", rec.Domain, fmt.Sprintf("Zertifikat erfolgreich ausgestellt (gültig bis %s, Aussteller: %s)",
		leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), issuerCN))

	// Fire outgoing app webhook if configured.
	updated, err := m.store.Get(rec.ID)
	if err == nil && updated.WebhookURL != "" {
		m.notifyWebhook(ctx, updated, "cert.renewed", chainPEM, keyPEM)
	}
	return nil
}

// TestWebhook sends a test webhook for domainID (with current cert bundle if available).
func (m *Manager) TestWebhook(ctx context.Context, domainID string) error {
	rec, err := m.store.Get(domainID)
	if err != nil {
		return err
	}
	if rec.WebhookURL == "" {
		return fmt.Errorf("keine Webhook-URL für %s konfiguriert", rec.Domain)
	}
	chainPEM, keyPEM, _ := m.store.ReadCertFiles(rec.ID)
	if err := m.webhooks.Send(ctx, rec, "cert.test", chainPEM, keyPEM); err != nil {
		_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
			d.LastWebhookAt = time.Now().UTC()
			d.LastWebhookStatus = "Fehler: " + err.Error()
		})
		m.store.Log("ERROR", rec.Domain, fmt.Sprintf("Test-Webhook fehlgeschlagen: %v", err))
		return err
	}
	_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
		d.LastWebhookAt = time.Now().UTC()
		d.LastWebhookStatus = "OK (Test)"
	})
	m.store.Log("INFO", rec.Domain, "Test-Webhook erfolgreich zugestellt")
	return nil
}

func (m *Manager) notifyWebhook(ctx context.Context, rec store.DomainRecord, event string, chainPEM, keyPEM []byte) {
	if err := m.webhooks.Send(ctx, rec, event, chainPEM, keyPEM); err != nil {
		_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
			d.LastWebhookAt = time.Now().UTC()
			d.LastWebhookStatus = "Fehler: " + err.Error()
		})
		m.store.Log("WARN", rec.Domain, fmt.Sprintf("Webhook fehlgeschlagen: %v", err))
		return
	}
	_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
		d.LastWebhookAt = time.Now().UTC()
		d.LastWebhookStatus = "OK"
	})
	m.store.Log("INFO", rec.Domain, "App-Webhook erfolgreich benachrichtigt")
}

// CNAMECheckEntry describes the outcome for a single _acme-challenge.<name> lookup.
type CNAMECheckEntry struct {
	OK            bool   `json:"ok"`
	ChallengeName string `json:"challenge_name"`
	ActualTarget  string `json:"actual_target,omitempty"`
	Message       string `json:"message"`
}

// CNAMECheckResult describes the outcome of a public DNS CNAME check across the primary domain and all SANs.
type CNAMECheckResult struct {
	OK             bool              `json:"ok"`
	ChallengeName  string            `json:"challenge_name"`
	ExpectedTarget string            `json:"expected_target"`
	ActualTarget   string            `json:"actual_target,omitempty"`
	Message        string            `json:"message"`
	Checks         []CNAMECheckEntry `json:"checks,omitempty"`
}

// CheckCNAME verifies that every _acme-challenge.<name> (primary domain + all SANs) points via CNAME to <subdomain>.<zone>.
func (m *Manager) CheckCNAME(ctx context.Context, domainID string) (CNAMECheckResult, error) {
	rec, err := m.store.Get(domainID)
	if err != nil {
		return CNAMECheckResult{}, err
	}
	expected := m.ChallengeTarget(rec.Subdomain)

	seen := make(map[string]bool)
	var chalNames []string
	for _, name := range rec.AllNames() {
		cn := ChallengeRecordName(name)
		if !seen[cn] {
			seen[cn] = true
			chalNames = append(chalNames, cn)
		}
	}

	res := CNAMECheckResult{
		ChallengeName:  chalNames[0],
		ExpectedTarget: expected,
		Checks:         make([]CNAMECheckEntry, 0, len(chalNames)),
	}

	c := &dns.Client{Timeout: 5 * time.Second}
	var problems []string

	for _, chalName := range chalNames {
		entry := CNAMECheckEntry{ChallengeName: chalName}

		msg := new(dns.Msg)
		msg.SetQuestion(chalName, dns.TypeCNAME)
		msg.RecursionDesired = true

		reply, _, err := c.ExchangeContext(ctx, msg, m.cfg.PropagationResolver)
		if err != nil {
			entry.Message = fmt.Sprintf("DNS-Abfrage fehlgeschlagen: %v", err)
			problems = append(problems, fmt.Sprintf("%s (%s)", chalName, entry.Message))
			res.Checks = append(res.Checks, entry)
			continue
		}

		found := false
		for _, ans := range reply.Answer {
			if cn, ok := ans.(*dns.CNAME); ok {
				found = true
				entry.ActualTarget = strings.ToLower(cn.Target)
				if entry.ActualTarget == expected {
					entry.OK = true
					entry.Message = "OK"
				} else {
					entry.Message = fmt.Sprintf("zeigt auf %s statt %s", entry.ActualTarget, expected)
					problems = append(problems, fmt.Sprintf("%s: %s", chalName, entry.Message))
				}
				break
			}
		}
		if !found {
			entry.Message = fmt.Sprintf("kein CNAME gefunden (erwartet %s)", expected)
			problems = append(problems, fmt.Sprintf("%s: %s", chalName, entry.Message))
		}
		res.Checks = append(res.Checks, entry)
	}

	if len(res.Checks) > 0 {
		res.ActualTarget = res.Checks[0].ActualTarget
	}

	if len(problems) == 0 {
		res.OK = true
		if len(chalNames) == 1 {
			res.Message = "CNAME ist korrekt eingerichtet."
		} else {
			res.Message = fmt.Sprintf("Alle %d CNAMEs sind korrekt eingerichtet.", len(chalNames))
		}
		return res, nil
	}

	res.OK = false
	res.Message = "CNAME-Fehler: " + strings.Join(problems, " | ")
	return res, nil
}

func (m *Manager) waitForDNS(ctx context.Context, chalName, expectedTXT string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	udpClient := &dns.Client{Timeout: 3 * time.Second}
	tcpClient := &dns.Client{Net: "tcp", Timeout: 4 * time.Second}

	for time.Now().Before(deadline) {
		msg := new(dns.Msg)
		msg.SetQuestion(chalName, dns.TypeTXT)
		msg.RecursionDesired = true
		msg.SetEdns0(4096, false)

		reply, _, err := udpClient.ExchangeContext(ctx, msg, m.cfg.PropagationResolver)
		if err == nil && reply != nil && reply.Truncated {
			reply, _, err = tcpClient.ExchangeContext(ctx, msg, m.cfg.PropagationResolver)
		}
		if err == nil && reply != nil {
			for _, ans := range reply.Answer {
				if txt, ok := ans.(*dns.TXT); ok {
					for _, v := range txt.Txt {
						if v == expectedTXT {
							return nil
						}
					}
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return fmt.Errorf("TXT-Wert nach %s nicht über %s sichtbar", timeout, m.cfg.PropagationResolver)
}

// NeedsRenewal returns true if the domain has no valid cert or is within the renewal window.
func NeedsRenewal(rec store.DomainRecord, now time.Time, renewBeforeDays int) bool {
	if rec.NotAfter.IsZero() {
		return true
	}
	remaining := rec.NotAfter.Sub(now)
	if remaining <= 0 {
		return true
	}
	threshold := time.Duration(renewBeforeDays) * 24 * time.Hour
	if !rec.NotBefore.IsZero() && rec.NotAfter.After(rec.NotBefore) {
		lifetime := rec.NotAfter.Sub(rec.NotBefore)
		third := lifetime / 3
		if third < threshold {
			threshold = third
		}
	}
	return remaining <= threshold
}

// StartScheduler runs periodic automatic renewals in the background until ctx is cancelled.
func (m *Manager) StartScheduler(ctx context.Context) {
	interval := time.Duration(m.cfg.CheckIntervalHours) * time.Hour
	go func() {
		// Short startup delay so DNS and HTTP are up first.
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		m.checkAll(ctx)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.checkAll(ctx)
			}
		}
	}()
}

func (m *Manager) checkAll(ctx context.Context) {
	now := time.Now().UTC()
	for _, rec := range m.store.List() {
		if ctx.Err() != nil {
			return
		}
		if NeedsRenewal(rec, now, m.cfg.RenewBeforeDays) {
			log.Printf("[scheduler] Erneuerung fällig für %s (%s)", rec.Domain, rec.ID)
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			if err := m.IssueOrRenew(reqCtx, rec.ID); err != nil {
				log.Printf("[scheduler] Fehler bei %s: %v", rec.Domain, err)
			}
			cancel()
		}
	}
}

func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in %s", path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
