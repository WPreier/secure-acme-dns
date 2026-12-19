// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/store"
)

// Payload is the JSON body POSTed to app webhooks on certificate renewal or test.
type Payload struct {
	Event        string    `json:"event"`
	ID           string    `json:"id"`
	Domain       string    `json:"domain"`
	SANs         []string  `json:"sans,omitempty"`
	Serial       string    `json:"serial,omitempty"`
	NotBefore    time.Time `json:"not_before,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	FullchainPEM string    `json:"fullchain_pem,omitempty"`
	PrivkeyPEM   string    `json:"privkey_pem,omitempty"`
	SentAt       time.Time `json:"sent_at"`
}

// Sender delivers signed HTTP webhook notifications to internal apps.
type Sender struct {
	client *http.Client
}

// NewSender returns a webhook sender with sensible timeouts.
func NewSender() *Sender {
	return &Sender{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

// Send posts payload to rec.WebhookURL with up to 3 attempts.
func (s *Sender) Send(ctx context.Context, rec store.DomainRecord, event string, fullchainPEM, privkeyPEM []byte) error {
	if rec.WebhookURL == "" {
		return nil
	}
	payload := Payload{
		Event:        event,
		ID:           rec.ID,
		Domain:       rec.Domain,
		SANs:         rec.SANs,
		Serial:       rec.Serial,
		NotBefore:    rec.NotBefore,
		NotAfter:     rec.NotAfter,
		FullchainPEM: string(fullchainPEM),
		PrivkeyPEM:   string(privkeyPEM),
		SentAt:       time.Now().UTC(),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	var lastErr error
	backoffs := []time.Duration{0, 2 * time.Second, 5 * time.Second}
	for attempt, wait := range backoffs {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rec.WebhookURL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("build webhook request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "acme-dns-service/1.0")
		req.Header.Set("X-Acme-Event", event)
		if rec.WebhookSecret != "" {
			mac := hmac.New(sha256.New, []byte(rec.WebhookSecret))
			mac.Write(body)
			req.Header.Set("X-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}

		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("attempt %d: %w", attempt+1, err)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("attempt %d: HTTP %d", attempt+1, resp.StatusCode)
	}
	return lastErr
}
