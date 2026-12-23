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
	"github.com/WPreier/secure-acme-dns/internal/i18n"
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
		return i18n.Errorf("Erneuerung für %s läuft bereits", "Renewal for %s is already running", rec.Domain)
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
		d.SetError(i18n.Text{})
	})
	m.store.Log("INFO", rec.Domain, i18n.Sprintf("Starte DNS-01 Ausstellung (%s)", "Starting DNS-01 issuance (%s)", m.cfg.ACMEEnv))

	err = m.runOrder(ctx, rec)
	if err != nil {
		_ = m.store.Update(domainID, func(d *store.DomainRecord) {
			d.Status = "error"
			d.SetError(i18n.ErrText(err))
		})
		m.store.Log("ERROR", rec.Domain, i18n.Sprintf("Fehler: %v", "Error: %v", err))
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
			return i18n.Errorf("keine dns-01 Challenge für %s erhalten", "no dns-01 challenge received for %s", authz.Identifier.Value)
		}
		txtVal, err := client.DNS01ChallengeRecord(dnsChal.Token)
		if err != nil {
			return fmt.Errorf("DNS01ChallengeRecord: %w", err)
		}
		if err := m.dns.AddTXT(targetFQDN, txtVal); err != nil {
			return i18n.Errorf("TXT setzen: %v", "publish TXT: %v", err)
		}

		m.store.Log("INFO", rec.Domain, i18n.Sprintf("TXT für %s veröffentlicht unter %s", "TXT for %s published at %s", authz.Identifier.Value, targetFQDN))
		if err := m.waitForDNS(ctx, ChallengeRecordName(authz.Identifier.Value), txtVal, 10*time.Second); err != nil {
			m.store.Log("WARN", rec.Domain, i18n.Sprintf("Externe DNS-Vorprüfung für %s unvollständig (%v), versuche Let's Encrypt direkt",
				"External DNS pre-check for %s incomplete (%v), trying Let's Encrypt directly", authz.Identifier.Value, err))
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
		return i18n.Errorf("Schlüssel erzeugen: %v", "generate key: %v", err)
	}
	csrTemplate := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: names[0]},
		DNSNames: names,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, certKey)
	if err != nil {
		return i18n.Errorf("CSR erzeugen: %v", "create CSR: %v", err)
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
		return i18n.Errorf("leere Zertifikatskette von Let's Encrypt erhalten", "received empty certificate chain from Let's Encrypt")
	}

	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		return i18n.Errorf("Zertifikat parsen: %v", "parse certificate: %v", err)
	}

	var chainPEM []byte
	for _, der := range derChain {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return i18n.Errorf("Schlüssel kodieren: %v", "encode key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := m.store.SaveCertFiles(rec.ID, chainPEM, keyPEM); err != nil {
		return i18n.Errorf("Zertifikatsdateien speichern: %v", "save certificate files: %v", err)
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
		d.SetError(i18n.Text{})
	})
	m.store.Log("INFO", rec.Domain, i18n.Sprintf("Zertifikat erfolgreich ausgestellt (gültig bis %s, Aussteller: %s)",
		"Certificate issued successfully (valid until %s, issuer: %s)",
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
		return i18n.Errorf("keine Webhook-URL für %s konfiguriert", "no webhook URL configured for %s", rec.Domain)
	}
	chainPEM, keyPEM, _ := m.store.ReadCertFiles(rec.ID)
	if err := m.webhooks.Send(ctx, rec, "cert.test", chainPEM, keyPEM); err != nil {
		_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
			d.SetWebhookStatus(time.Now().UTC(), i18n.Sprintf("Fehler: %v", "Error: %v", err))
		})
		m.store.Log("ERROR", rec.Domain, i18n.Sprintf("Test-Webhook fehlgeschlagen: %v", "Test webhook failed: %v", err))
		return err
	}
	_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
		d.SetWebhookStatus(time.Now().UTC(), i18n.Same("OK (Test)"))
	})
	m.store.Log("INFO", rec.Domain, i18n.Text{DE: "Test-Webhook erfolgreich zugestellt", EN: "Test webhook delivered successfully"})
	return nil
}

func (m *Manager) notifyWebhook(ctx context.Context, rec store.DomainRecord, event string, chainPEM, keyPEM []byte) {
	if err := m.webhooks.Send(ctx, rec, event, chainPEM, keyPEM); err != nil {
		_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
			d.SetWebhookStatus(time.Now().UTC(), i18n.Sprintf("Fehler: %v", "Error: %v", err))
		})
		m.store.Log("WARN", rec.Domain, i18n.Sprintf("Webhook fehlgeschlagen: %v", "Webhook failed: %v", err))
		return
	}
	_ = m.store.Update(rec.ID, func(d *store.DomainRecord) {
		d.SetWebhookStatus(time.Now().UTC(), i18n.Same("OK"))
	})
	m.store.Log("INFO", rec.Domain, i18n.Text{DE: "App-Webhook erfolgreich benachrichtigt", EN: "App webhook notified successfully"})
}

// CNAMECheckEntry describes the outcome for a single _acme-challenge.<name> lookup.
type CNAMECheckEntry struct {
	OK            bool   `json:"ok"`
	ChallengeName string `json:"challenge_name"`
	ActualTarget  string `json:"actual_target,omitempty"`
	Message       string `json:"message"`
	MessageEN     string `json:"message_en"`
}

func (e *CNAMECheckEntry) setText(t i18n.Text) { e.Message, e.MessageEN = t.DE, t.EN }

// CNAMECheckResult describes the outcome of a public DNS CNAME check across the primary domain and all SANs.
type CNAMECheckResult struct {
	OK             bool              `json:"ok"`
	ChallengeName  string            `json:"challenge_name"`
	ExpectedTarget string            `json:"expected_target"`
	ActualTarget   string            `json:"actual_target,omitempty"`
	Message        string            `json:"message"`
	MessageEN      string            `json:"message_en"`
	Checks         []CNAMECheckEntry `json:"checks,omitempty"`
}

func (r *CNAMECheckResult) setText(t i18n.Text) { r.Message, r.MessageEN = t.DE, t.EN }

// Text returns the summary in both languages.
func (r CNAMECheckResult) Text() i18n.Text { return i18n.Text{DE: r.Message, EN: r.MessageEN} }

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
	var problemsDE, problemsEN []string
	fail := func(entry *CNAMECheckEntry, t i18n.Text) {
		entry.setText(t)
		problemsDE = append(problemsDE, entry.ChallengeName+": "+t.DE)
		problemsEN = append(problemsEN, entry.ChallengeName+": "+t.EN)
	}

	for _, chalName := range chalNames {
		entry := CNAMECheckEntry{ChallengeName: chalName}

		msg := new(dns.Msg)
		msg.SetQuestion(chalName, dns.TypeCNAME)
		msg.RecursionDesired = true

		reply, _, err := c.ExchangeContext(ctx, msg, m.cfg.PropagationResolver)
		if err != nil {
			fail(&entry, i18n.Sprintf("DNS-Abfrage fehlgeschlagen: %v", "DNS query failed: %v", err))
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
					entry.setText(i18n.Same("OK"))
				} else {
					fail(&entry, i18n.Sprintf("zeigt auf %s statt %s", "points to %s instead of %s", entry.ActualTarget, expected))
				}
				break
			}
		}
		if !found {
			fail(&entry, i18n.Sprintf("kein CNAME gefunden (erwartet %s)", "no CNAME found (expected %s)", expected))
		}
		res.Checks = append(res.Checks, entry)
	}

	if len(res.Checks) > 0 {
		res.ActualTarget = res.Checks[0].ActualTarget
	}

	if len(problemsDE) == 0 {
		res.OK = true
		if len(chalNames) == 1 {
			res.setText(i18n.Text{DE: "CNAME ist korrekt eingerichtet.", EN: "CNAME is configured correctly."})
		} else {
			res.setText(i18n.Sprintf("Alle %d CNAMEs sind korrekt eingerichtet.", "All %d CNAMEs are configured correctly.", len(chalNames)))
		}
		return res, nil
	}

	res.OK = false
	res.setText(i18n.Text{
		DE: "CNAME-Fehler: " + strings.Join(problemsDE, " | "),
		EN: "CNAME error: " + strings.Join(problemsEN, " | "),
	})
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
	return i18n.Errorf("TXT-Wert nach %s nicht über %s sichtbar", "TXT value not visible via %[2]s after %[1]s", timeout, m.cfg.PropagationResolver)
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
