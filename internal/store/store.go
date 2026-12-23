// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/i18n"
)

var (
	ErrNotFound = errors.New("domain not found")
	ErrExists   = errors.New("domain id already exists")
	slugRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// DomainRecord holds configuration and certificate state for one managed certificate.
type DomainRecord struct {
	ID                string    `json:"id"`
	Domain            string    `json:"domain"`
	SANs              []string  `json:"sans,omitempty"`
	Subdomain         string    `json:"subdomain"`
	WebhookURL        string    `json:"webhook_url,omitempty"`
	WebhookSecret     string    `json:"webhook_secret,omitempty"`
	Status            string    `json:"status"` // pending, renewing, valid, error
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	Serial            string    `json:"serial,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	LastRenewedAt     time.Time `json:"last_renewed_at,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	LastErrorEN       string    `json:"last_error_en,omitempty"`
	LastWebhookAt     time.Time `json:"last_webhook_at,omitempty"`
	LastWebhookStatus string    `json:"last_webhook_status,omitempty"`
	LastWebhookEN     string    `json:"last_webhook_status_en,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// SetError stores the last error in both languages. An empty Text clears it.
func (d *DomainRecord) SetError(t i18n.Text) { d.LastError, d.LastErrorEN = t.DE, t.EN }

// ErrorText returns the last error in both languages.
func (d DomainRecord) ErrorText() i18n.Text { return i18n.Text{DE: d.LastError, EN: d.LastErrorEN} }

// SetWebhookStatus stores the outcome of the last webhook delivery in both languages.
func (d *DomainRecord) SetWebhookStatus(at time.Time, t i18n.Text) {
	d.LastWebhookAt, d.LastWebhookStatus, d.LastWebhookEN = at, t.DE, t.EN
}

// WebhookText returns the last webhook status in both languages.
func (d DomainRecord) WebhookText() i18n.Text {
	return i18n.Text{DE: d.LastWebhookStatus, EN: d.LastWebhookEN}
}

// AllNames returns the primary domain plus any extra SANs without duplicates.
func (d DomainRecord) AllNames() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	add(d.Domain)
	for _, s := range d.SANs {
		add(s)
	}
	return out
}

// LogEntry records a human-readable internal event for the web dashboard.
type LogEntry struct {
	Time      time.Time `json:"time"`
	Level     string    `json:"level"` // INFO, WARN, ERROR
	Domain    string    `json:"domain,omitempty"`
	Message   string    `json:"message"`
	MessageEN string    `json:"message_en,omitempty"`
}

// Text returns the message in both languages.
func (e LogEntry) Text() i18n.Text { return i18n.Text{DE: e.Message, EN: e.MessageEN} }

type stateFile struct {
	Domains map[string]*DomainRecord `json:"domains"`
	Logs    []LogEntry               `json:"logs"`
}

// Store persists managed domains, certificates, and recent log entries on disk.
type Store struct {
	mu      sync.RWMutex
	dataDir string
	state   stateFile
}

// Open initializes the data directory and loads existing state if present.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "certs"), 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Store{
		dataDir: dataDir,
		state: stateFile{
			Domains: make(map[string]*DomainRecord),
		},
	}
	path := s.statePath()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(data, &s.state); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if s.state.Domains == nil {
		s.state.Domains = make(map[string]*DomainRecord)
	}
	s.resetInterrupted(time.Now())
	return s, nil
}

// resetInterrupted clears "renewing" left behind by a crash or restart: no order survives the process.
func (s *Store) resetInterrupted(now time.Time) {
	for _, d := range s.List() {
		if d.Status != "renewing" {
			continue
		}
		status := "pending"
		if d.NotAfter.After(now) {
			status = "valid"
		}
		_ = s.Update(d.ID, func(r *DomainRecord) { r.Status = status })
		s.Log("WARN", d.Domain, i18n.Sprintf("Erneuerung wurde durch einen Neustart unterbrochen, Status zurückgesetzt auf %s",
			"Renewal was interrupted by a restart, status reset to %s", status))
	}
}

func (s *Store) statePath() string {
	return filepath.Join(s.dataDir, "state.json")
}

// DataDir returns the store root directory.
func (s *Store) DataDir() string { return s.dataDir }

// CertDir returns the directory where fullchain.pem and privkey.pem are stored for id.
func (s *Store) CertDir(id string) string {
	return filepath.Join(s.dataDir, "certs", id)
}

// FullchainPath returns the path to fullchain.pem for id.
func (s *Store) FullchainPath(id string) string {
	return filepath.Join(s.CertDir(id), "fullchain.pem")
}

// PrivkeyPath returns the path to privkey.pem for id.
func (s *Store) PrivkeyPath(id string) string {
	return filepath.Join(s.CertDir(id), "privkey.pem")
}

// List returns all managed domains sorted by ID.
func (s *Store) List() []DomainRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DomainRecord, 0, len(s.state.Domains))
	for _, d := range s.state.Domains {
		cp := *d
		cp.SANs = append([]string(nil), d.SANs...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns a copy of the domain record with the given ID.
func (s *Store) Get(id string) (DomainRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.state.Domains[id]
	if !ok {
		return DomainRecord{}, ErrNotFound
	}
	cp := *d
	cp.SANs = append([]string(nil), d.SANs...)
	return cp, nil
}

// Add registers a new domain record.
func (s *Store) Add(rec DomainRecord) (DomainRecord, error) {
	rec.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Domain), "."))
	if rec.Domain == "" {
		return rec, fmt.Errorf("domain must not be empty")
	}
	if rec.ID == "" {
		rec.ID = MakeSlug(rec.Domain)
	} else {
		rec.ID = strings.ToLower(strings.TrimSpace(rec.ID))
	}
	if !slugRe.MatchString(rec.ID) {
		return rec, fmt.Errorf("invalid id %q (use a-z, 0-9, -)", rec.ID)
	}
	if rec.Subdomain == "" {
		rec.Subdomain = rec.ID
	} else {
		rec.Subdomain = strings.ToLower(strings.TrimSpace(rec.Subdomain))
	}
	if !slugRe.MatchString(rec.Subdomain) {
		return rec, fmt.Errorf("invalid subdomain label %q (use a-z, 0-9, -)", rec.Subdomain)
	}
	if rec.Status == "" {
		rec.Status = "pending"
	}
	rec.CreatedAt = time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Domains[rec.ID]; exists {
		return rec, ErrExists
	}
	cp := rec
	cp.SANs = append([]string(nil), rec.SANs...)
	s.state.Domains[rec.ID] = &cp
	if err := s.saveLocked(); err != nil {
		delete(s.state.Domains, rec.ID)
		return rec, err
	}
	return rec, nil
}

// Update modifies an existing domain record atomically via callback.
func (s *Store) Update(id string, fn func(*DomainRecord)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.state.Domains[id]
	if !ok {
		return ErrNotFound
	}
	fn(d)
	return s.saveLocked()
}

// Delete removes a domain record and its certificate directory.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Domains[id]; !ok {
		return ErrNotFound
	}
	delete(s.state.Domains, id)
	if err := s.saveLocked(); err != nil {
		return err
	}
	_ = os.RemoveAll(s.CertDir(id))
	return nil
}

// SaveCertFiles writes fullchain.pem and privkey.pem atomically to disk.
func (s *Store) SaveCertFiles(id string, fullchainPEM, privkeyPEM []byte) error {
	dir := s.CertDir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := atomicWriteFile(s.FullchainPath(id), fullchainPEM, 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(s.PrivkeyPath(id), privkeyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// ReadCertFiles reads fullchain.pem and privkey.pem for id.
func (s *Store) ReadCertFiles(id string) (fullchainPEM, privkeyPEM []byte, err error) {
	fullchainPEM, err = os.ReadFile(s.FullchainPath(id))
	if err != nil {
		return nil, nil, err
	}
	privkeyPEM, err = os.ReadFile(s.PrivkeyPath(id))
	if err != nil {
		return nil, nil, err
	}
	return fullchainPEM, privkeyPEM, nil
}

// Log appends an entry to the internal log ring buffer (max 100 entries) and mirrors the German text to stdout/journal.
func (s *Store) Log(level, domain string, msg i18n.Text) {
	if domain != "" {
		log.Printf("[%s] (%s) %s", level, domain, msg.DE)
	} else {
		log.Printf("[%s] %s", level, msg.DE)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := LogEntry{
		Time:      time.Now().UTC(),
		Level:     level,
		Domain:    domain,
		Message:   msg.DE,
		MessageEN: msg.EN,
	}
	s.state.Logs = append([]LogEntry{entry}, s.state.Logs...)
	if len(s.state.Logs) > 100 {
		s.state.Logs = s.state.Logs[:100]
	}
	_ = s.saveLocked()
}

// Logs returns the most recent log entries (newest first).
func (s *Store) Logs() []LogEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]LogEntry, len(s.state.Logs))
	copy(cp, s.state.Logs)
	return cp
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.statePath(), data, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// MakeSlug derives a safe DNS-label/ID slug from a domain name.
func MakeSlug(domain string) string {
	s := strings.ToLower(strings.TrimSpace(domain))
	s = strings.TrimPrefix(s, "*.")
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		return "cert"
	}
	return out
}
