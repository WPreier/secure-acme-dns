// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/ecdsa"
	"crypto/sha512"
	"encoding/json/v2"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
)

type transport func(*http.Request) *http.Response

func (fn transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req), nil
}

func TestSignedPostAsGetAndNonce(t *testing.T) {
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := policy.Lab("nginx", 1000)
	c := Client{profile: p, key: key, kid: origin + "/my-account/lab"}
	c.config.Nonce = origin + "/nonce-plz"
	attempts, nonces := 0, 0
	mode := "recover"
	url := origin + "/my-order/one"
	c.http = Transport(nil)
	c.http.Transport = transport(func(req *http.Request) *http.Response {
		resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}
		if req.Method == "HEAD" && req.URL.String() == c.config.Nonce {
			nonces++
			resp.Header.Set("Replay-Nonce", fmt.Sprintf("nonce%d", nonces))
			return resp
		}
		attempts++
		body, _ := io.ReadAll(req.Body)
		var jws map[string]string
		if req.Method != "POST" || req.URL.String() != url || req.Header.Get("Content-Type") != "application/jose+json" ||
			json.Unmarshal(body, &jws) != nil || len(jws) != 3 || jws["payload"] != "" {
			t.Fatal("not POST-as-GET")
		}
		var h map[string]string
		protected, _ := raw.DecodeString(jws["protected"])
		sig, _ := raw.DecodeString(jws["signature"])
		digest := sha512.Sum384([]byte(jws["protected"] + "."))
		if json.Unmarshal(protected, &h) != nil || len(h) != 4 || h["url"] != url || h["kid"] != c.kid || h["alg"] != "ES384" ||
			h["nonce"] != fmt.Sprintf("nonce%d", attempts) || len(sig) != 96 ||
			!ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatal("invalid signature or stale nonce")
		}
		switch {
		case mode == "redirect":
			resp.StatusCode = 307
			resp.Header.Set("Location", origin+"/other")
		case mode == "lost":
			resp.StatusCode = 503
		case attempts == 1 || mode == "reject":
			resp.StatusCode = 400
			resp.Body = io.NopCloser(strings.NewReader(`{"type":"urn:ietf:params:acme:error:badNonce"}`))
		default:
			resp.Header.Set("Retry-After", "7")
			// A reused authorization is already ready: no DNS side effect.
			resp.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(
				`{"status":"ready","profile":"classic","identifiers":[{"type":"dns","value":"nginx.lab.test"}],"authorizations":[%q],"finalize":%q,"expires":%q}`,
				origin+"/authZ/a", origin+"/finalize-order/one", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))))
		}
		return resp
	})
	v, err := c.Inspect(t.Context(), url)
	if err != nil || attempts != 2 || v.Wait != 7*time.Second || v.Status != "ready" || v.TXT != "" {
		t.Fatal("nonce recovery or polling failed")
	}
	for _, tc := range []struct {
		mode  string
		tries int
	}{{"lost", 1}, {"redirect", 1}, {"reject", 3}} {
		mode = tc.mode
		before := attempts
		if _, err := c.Inspect(t.Context(), url); err == nil || attempts != before+tc.tries {
			t.Fatalf("unbounded retry: %s", mode)
		}
	}
	before := attempts
	for _, u := range []string{"https://invalid.test/dir", "http://127.0.0.1:14000/my-order/a",
		origin + "/order-plz", url + "?query", url + "/..", url + "#fragment", url + "%2f"} {
		if _, err := c.Inspect(t.Context(), u); err == nil || attempts != before {
			t.Fatal("unapproved link")
		}
	}
}
