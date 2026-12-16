// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
)

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type order struct {
	Status         string         `json:"status"`
	Profile        string         `json:"profile"`
	Identifiers    []identifier   `json:"identifiers"`
	Authorizations []string       `json:"authorizations"`
	Finalize       string         `json:"finalize"`
	Certificate    string         `json:"certificate"`
	Expires        time.Time      `json:"expires"`
	Error          map[string]any `json:"error"`
}

type challenge struct {
	Type      string         `json:"type"`
	URL       string         `json:"url"`
	Token     string         `json:"token"`
	Status    string         `json:"status"`
	Account   string         `json:"accounturi"`
	Issuers   []string       `json:"issuer-domain-names"`
	Validated string         `json:"validated"`
	Error     map[string]any `json:"error"`
}

type authorization struct {
	Status     string      `json:"status"`
	Identifier identifier  `json:"identifier"`
	Challenges []challenge `json:"challenges"`
	Expires    time.Time   `json:"expires"`
	Wildcard   bool        `json:"wildcard"`
}

// View describes the next permitted action for an existing order. Data in
// this type stays on the issuer and is never returned through the webhook.
type View struct {
	Status                                string
	Challenge, TXT, Finalize, Certificate string
	Wait                                  time.Duration
	Expires                               time.Time
}

func (c *Client) checkOrder(body []byte) (order, error) {
	var o order
	if jsonstrict.Decode(body, &o, maxResponse) != nil ||
		o.Profile != c.profile.ACMEProfile || len(o.Identifiers) != 1 ||
		o.Identifiers[0] != (identifier{"dns", c.profile.DNSName()}) ||
		len(o.Authorizations) != 1 || !link(o.Authorizations[0], "/authZ/") ||
		!link(o.Finalize, "/finalize-order/") {
		return o, ErrCA
	}
	if o.Status == "invalid" || !time.Now().Before(o.Expires) {
		return o, ErrTerminal
	}
	if len(o.Error) > 0 {
		return o, ErrCA
	}
	return o, nil
}

func (c *Client) NewOrder(ctx context.Context) (string, error) {
	res, err := c.post(ctx, c.config.Order, map[string]any{
		"identifiers": []identifier{{"dns", c.profile.DNSName()}},
		"profile":     c.profile.ACMEProfile,
	})
	if err != nil || res.status != 201 || !link(res.location, "/my-order/") {
		return "", ErrCA
	}
	if _, err = c.checkOrder(res.body); err != nil {
		return "", err
	}
	return res.location, nil
}

func (c *Client) Inspect(ctx context.Context, url string) (View, error) {
	if !link(url, "/my-order/") {
		return View{}, ErrCA
	}
	res, err := c.post(ctx, url, nil)
	if err != nil {
		return View{}, err
	}
	o, err := c.checkOrder(res.body)
	if err != nil {
		return View{}, err
	}
	v := View{Status: o.Status, Wait: delay(res.retry), Expires: o.Expires}
	switch o.Status {
	case "valid":
		if !link(o.Certificate, "/certZ/") {
			return View{}, ErrCA
		}
		v.Certificate = o.Certificate
	case "ready":
		v.Finalize = o.Finalize
	case "pending":
		authz, err := c.post(ctx, o.Authorizations[0], nil)
		if err != nil {
			return View{}, err
		}
		var auth authorization
		if jsonstrict.Decode(authz.body, &auth, maxResponse) != nil || auth.Wildcard ||
			auth.Identifier != o.Identifiers[0] {
			return View{}, ErrCA
		}
		if auth.Expires.Before(v.Expires) {
			v.Expires = auth.Expires
		}
		if !time.Now().Before(v.Expires) || auth.Status == "invalid" {
			return View{}, ErrTerminal
		}
		v.Wait = max(v.Wait, delay(authz.retry))
		if auth.Status == "valid" {
			return v, nil
		}
		if auth.Status != "pending" {
			return View{}, ErrCA
		}
		for _, ch := range auth.Challenges {
			if ch.Type != "dns-01" {
				continue
			}
			if ch.Status == "processing" || ch.Status == "valid" {
				return v, nil
			}
			if ch.Status != "pending" || !link(ch.URL, "/chalZ/") || v.Challenge != "" {
				return View{}, ErrCA
			}
			v.Challenge = ch.URL
			v.TXT, err = c.dnsValue(ch.Token)
			if err != nil {
				return View{}, err
			}
		}
		if v.Challenge == "" {
			return View{}, ErrCA
		}
	case "processing": // wait for the same URL, never create another order
	default:
		return View{}, ErrCA
	}
	return v, nil
}

func (c *Client) Confirm(ctx context.Context, url string) error {
	if !link(url, "/chalZ/") {
		return ErrCA
	}
	res, err := c.post(ctx, url, struct{}{})
	var ch challenge
	if err != nil || jsonstrict.Decode(res.body, &ch, maxResponse) != nil ||
		ch.URL != url || ch.Type != "dns-01" || ch.Status == "invalid" {
		return ErrCA
	}
	return nil
}

func (c *Client) Finalize(ctx context.Context, url string, csr []byte) error {
	if !link(url, "/finalize-order/") {
		return ErrCA
	}
	res, err := c.post(ctx, url, map[string]string{"csr": raw.EncodeToString(csr)})
	if err != nil {
		return err
	}
	_, err = c.checkOrder(res.body)
	return err
}

func (c *Client) Certificate(ctx context.Context, url string) ([]byte, error) {
	if !link(url, "/certZ/") {
		return nil, ErrCA
	}
	res, err := c.post(ctx, url, nil)
	if err != nil || res.status != 200 {
		return nil, ErrCA
	}
	return res.body, nil
}
