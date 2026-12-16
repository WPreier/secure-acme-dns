// SPDX-License-Identifier: Apache-2.0

// Package acme implements the small RFC 8555 subset used by the local Pebble
// fixture. No system roots, environment proxies, redirects or selectable CA.
package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/policy"
)

const (
	maxResponse = 64 << 10
	origin      = "https://127.0.0.1:14000"
)

var (
	ErrCA       = errors.New("lab CA unavailable or unexpected response")
	ErrTerminal = errors.New("lab CA rejected order")
	raw         = base64.RawURLEncoding
	resource    = regexp.MustCompile(`^https://127\.0\.0\.1:14000/(dir|nonce-plz|sign-me-up|order-plz|(my-account|my-order|finalize-order|authZ|chalZ|certZ)/[a-zA-Z0-9_-]{1,256})$`)
)

// This lab targets one pinned fixture. A Location or link cannot change
// origin or substitute a state-changing endpoint for a read-only resource.
func link(url, path string) bool {
	return strings.HasPrefix(url, origin+path) && resource.MatchString(url)
}

type directory struct {
	Nonce     string `json:"newNonce"`
	Account   string `json:"newAccount"`
	Order     string `json:"newOrder"`
	Revoke    string `json:"revokeCert"`
	KeyChange string `json:"keyChange"`
	Renewal   string `json:"renewalInfo"`
	Meta      struct {
		Profiles map[string]string `json:"profiles"`
		EAB      bool              `json:"externalAccountRequired"`
		Terms    string            `json:"termsOfService"`
		CAA      []string          `json:"caaIdentities"`
	} `json:"meta"`
}

// RFC 7638 canonical member order, with fixed-width P-384 coordinates.
type jwk struct {
	Curve string `json:"crv"`
	Type  string `json:"kty"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

type Client struct {
	http            *http.Client
	config          directory
	profile         policy.Profile
	key             *ecdsa.PrivateKey
	public          jwk
	kid, thumbprint string
}

func Transport(roots *x509.CertPool) *http.Client {
	if roots == nil {
		roots = x509.NewCertPool()
	}
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
			DisableCompression: true, MaxResponseHeaderBytes: 8192, MaxConnsPerHost: 2,
		},
	}
}

func New(ctx context.Context, p policy.Profile, key *ecdsa.PrivateKey, roots *x509.CertPool) (*Client, error) {
	if !p.Valid() || key == nil || key.Curve != elliptic.P384() || roots == nil {
		return nil, ErrCA
	}
	point, err := key.PublicKey.Bytes()
	if err != nil || len(point) != 97 {
		return nil, ErrCA
	}
	pub := jwk{"P-384", "EC", raw.EncodeToString(point[1:49]), raw.EncodeToString(point[49:])}
	canonical, err := json.Marshal(pub)
	if err != nil {
		return nil, ErrCA
	}
	hash := sha256.Sum256(canonical)
	c := &Client{http: Transport(roots), profile: p, key: key, public: pub, thumbprint: raw.EncodeToString(hash[:])}
	d, err := c.do(ctx, "GET", p.Directory, nil)
	if err != nil || d.status != 200 || jsonstrict.Decode(d.body, &c.config, maxResponse) != nil ||
		c.config.Account != origin+"/sign-me-up" || c.config.Order != origin+"/order-plz" ||
		len(c.config.Meta.CAA) != 1 || c.config.Meta.CAA[0] != policy.CAAName ||
		c.config.Nonce != origin+"/nonce-plz" || c.config.Meta.EAB || c.config.Meta.Profiles[p.ACMEProfile] == "" {
		return nil, ErrCA
	}
	// Account lookup/registration is idempotent for the persisted account key.
	var account struct {
		Status  string   `json:"status"`
		Orders  string   `json:"orders"`
		Contact []string `json:"contact"`
		Key     jwk      `json:"key"`
	}
	res, err := c.post(ctx, c.config.Account, map[string]bool{"termsOfServiceAgreed": true})
	if err != nil || jsonstrict.Decode(res.body, &account, maxResponse) != nil || account.Status != "valid" ||
		account.Key != pub || !link(res.location, "/my-account/") {
		return nil, ErrCA
	}
	c.kid = res.location
	return c, nil
}

type response struct {
	body                   []byte
	status                 int
	nonce, location, retry string
}

func (c *Client) do(ctx context.Context, method, endpoint string, body []byte) (response, error) {
	if !resource.MatchString(endpoint) {
		return response{}, ErrCA
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return response{}, ErrCA
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/jose+json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return response{}, ErrCA
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return response{}, ErrCA
	}
	return response{data, res.StatusCode, res.Header.Get("Replay-Nonce"), res.Header.Get("Location"), res.Header.Get("Retry-After")}, nil
}

// nil means POST-as-GET (zero bytes). A challenge acknowledgement is {}.
func (c *Client) post(ctx context.Context, endpoint string, payload any) (response, error) {
	if !resource.MatchString(endpoint) {
		return response{}, ErrCA
	}
	encoded := ""
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return response{}, ErrCA
		}
		encoded = raw.EncodeToString(data)
	}
	for range 3 {
		res, err := c.do(ctx, "HEAD", c.config.Nonce, nil)
		if err != nil || res.status != 200 || res.nonce == "" {
			return response{}, ErrCA
		}
		header := map[string]any{"alg": "ES384", "nonce": res.nonce, "url": endpoint}
		if c.kid == "" {
			header["jwk"] = c.public
		} else {
			header["kid"] = c.kid
		}
		h, err := json.Marshal(header)
		if err != nil {
			return response{}, ErrCA
		}
		protected := raw.EncodeToString(h)
		sum := sha512.Sum384([]byte(protected + "." + encoded))
		r, s, err := ecdsa.Sign(rand.Reader, c.key, sum[:])
		if err != nil {
			return response{}, ErrCA
		}
		var signature [96]byte
		r.FillBytes(signature[:48])
		s.FillBytes(signature[48:])
		body, err := json.Marshal(map[string]string{
			"protected": protected, "payload": encoded, "signature": raw.EncodeToString(signature[:]),
		})
		if err != nil {
			return response{}, ErrCA
		}
		res, err = c.do(ctx, "POST", endpoint, body)
		if err != nil {
			return response{}, err
		}
		if res.status == 200 || res.status == 201 {
			return res, nil
		}
		var problem struct {
			Type   string `json:"type"`
			Detail string `json:"detail"`
			Status int    `json:"status"`
		}
		// Only an explicit badNonce proves the unconfirmed POST did not run.
		if res.status != 400 || jsonstrict.Decode(res.body, &problem, maxResponse) != nil ||
			problem.Type != "urn:ietf:params:acme:error:badNonce" {
			return response{}, ErrCA
		}
	}
	return response{}, ErrCA
}

func delay(header string) time.Duration {
	if n, err := strconv.ParseUint(header, 10, 32); err == nil {
		return max(250*time.Millisecond, time.Duration(n)*time.Second)
	}
	if at, err := http.ParseTime(header); err == nil {
		return max(250*time.Millisecond, time.Until(at))
	}
	return time.Second
}

func (c *Client) dnsValue(token string) (string, error) {
	t, err := raw.Strict().DecodeString(token)
	if err != nil || len(t) < 16 || len(token) > 256 || strings.ContainsAny(token, "\n\r") {
		return "", ErrCA
	}
	value := sha256.Sum256([]byte(token + "." + c.thumbprint))
	return raw.EncodeToString(value[:]), nil
}
