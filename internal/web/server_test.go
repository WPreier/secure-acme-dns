// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/dns01"
	"github.com/WPreier/secure-acme-dns/internal/i18n"
	"github.com/WPreier/secure-acme-dns/internal/localca"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

func TestWebAndAPI(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.APIToken = "test-token"
	cfg.UIUser = "admin"
	cfg.UIPass = "secret"
	cfg.AllowedCIDRs = []string{"192.168.36.0/24", "192.168.191.0/24", "127.0.0.1/32"}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := localca.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	mgr := acmeclient.NewManager(cfg, st, dnsSrv, webhook.NewSender())
	srv, err := NewServer(cfg, st, mgr, ca)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Blocked IP is rejected with 403
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed IP, got %d", rec.Code)
	}

	// 2. Allowed subnet passes health check
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "192.168.36.55:44321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}

	// 3. API rejects missing token
	req = httptest.NewRequest(http.MethodGet, "/api/v1/certs", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 4. API creates and updates domain
	body := bytes.NewBufferString(`{"domain":"app1.brz.co.at","subdomain":"app1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/certs", body)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created apiCertResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	updBody := bytes.NewBufferString(`{"webhook_url":"https://intern.brz.co.at/hook","webhook_secret":"s3cr3t"}`)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/certs/"+created.ID, updBody)
	req.RemoteAddr = "192.168.191.12:50001"
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://intern.brz.co.at/hook") {
		t.Fatalf("expected 200 on PUT update, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Internal CA root download + issue + self-signed API
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ca/root.crt", nil)
	req.RemoteAddr = "192.168.36.55:50002"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("CA root download failed: %d", rec.Code)
	}

	caReq := bytes.NewBufferString(`{"common_name":"kmbhelp","ips":["192.168.36.55"],"valid_days":365}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ca/issue", caReq)
	req.RemoteAddr = "192.168.36.55:50002"
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "BEGIN EC PRIVATE KEY") {
		t.Fatalf("CA issue failed: %d %s", rec.Code, rec.Body.String())
	}

	selfReq := bytes.NewBufferString(`{"common_name":"tesla.local","ips":["192.168.36.80"]}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ca/selfsigned", selfReq)
	req.RemoteAddr = "192.168.36.55:50002"
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"self_signed":true`) {
		t.Fatalf("Self-signed issue failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Web UI requires Basic Auth and renders dashboard + internal CA section (DE default)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.36.55:50002"
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Interne CA") {
		t.Fatalf("UI render DE failed: code=%d", rec.Code)
	}

	// 7. Web UI language switch to EN via ?lang=en + cookie persistence
	req = httptest.NewRequest(http.MethodGet, "/?lang=en", nil)
	req.RemoteAddr = "192.168.36.55:50002"
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Internal CA &amp; Self-Signed Certificates") {
		t.Fatalf("UI render EN failed: code=%d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "lang" || cookies[0].Value != "en" {
		t.Fatalf("expected lang=en cookie, got %+v", cookies)
	}
	// Follow-up request with cookie stays EN
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.36.55:50002"
	req.SetBasicAuth("admin", "secret")
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Managed Domains") {
		t.Fatalf("UI render EN via cookie failed: code=%d", rec.Code)
	}
}

func TestProxyHMACAuth(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.ProxyHMACSecret = "proxy-secret-123"

	st, _ := store.Open(cfg.DataDir)
	ca, _ := localca.Open(cfg.DataDir)
	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	mgr := acmeclient.NewManager(cfg, st, dnsSrv, webhook.NewSender())
	srv, err := NewServer(cfg, st, mgr, ca)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Missing HMAC -> 403
	req := httptest.NewRequest(http.MethodGet, "/api/v1/certs", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without proxy HMAC, got %d", rec.Code)
	}

	// Valid HMAC -> 200
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(cfg.ProxyHMACSecret))
	mac.Write([]byte("GET\n/api/v1/certs\n" + ts))
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req = httptest.NewRequest(http.MethodGet, "/api/v1/certs", nil)
	req.Header.Set("X-Proxy-Time", ts)
	req.Header.Set("X-Proxy-Signature", sig)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid proxy HMAC, got %d", rec.Code)
	}
}

func newTestServer(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := localca.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	srv, err := NewServer(cfg, st, acmeclient.NewManager(cfg, st, dnsSrv, webhook.NewSender()), ca)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), st
}

func TestCrossOriginRequestsAreRejected(t *testing.T) {
	h, st := newTestServer(t)
	cases := []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		blocked bool
	}{
		{"cross-site form", "POST", "/ui/domains/a-example/delete", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"same-site subdomain", "POST", "/ui/domains/a-example/delete", map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		{"foreign Origin without Sec-Fetch-Site", "POST", "/ui/domains/a-example/delete", map[string]string{"Origin": "http://evil.example"}, true},
		{"API without token", "POST", "/api/v1/certs", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"own form", "POST", "/ui/domains/a-example/delete", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"own form over plain HTTP", "POST", "/ui/domains/a-example/delete", map[string]string{"Origin": "http://example.com"}, false},
		{"API client without browser headers", "DELETE", "/api/v1/certs/a-example", nil, false},
		{"link from foreign page", "GET", "/", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := st.Get("a-example"); err != nil {
				if _, err := st.Add(store.DomainRecord{Domain: "a.example"}); err != nil {
					t.Fatal(err)
				}
			}
			req := httptest.NewRequest(tc.method, tc.path, nil) // Host: example.com
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if blocked := rec.Code == http.StatusForbidden; blocked != tc.blocked {
				t.Fatalf("code = %d, want blocked = %v", rec.Code, tc.blocked)
			}
			_, err := st.Get("a-example")
			if wantDeleted := !tc.blocked && tc.method != "GET"; (err != nil) != wantDeleted {
				t.Fatalf("deleted = %v, want %v", err != nil, wantDeleted)
			}
		})
	}
}

func TestUIShowsMessagesInSelectedLanguage(t *testing.T) {
	h, st := newTestServer(t)
	rec, err := st.Add(store.DomainRecord{Domain: "a.example", WebhookURL: "https://a.example/hook"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(rec.ID, func(d *store.DomainRecord) {
		d.SetError(i18n.Text{DE: "Fehler-DE", EN: "error-EN"})
		d.SetWebhookStatus(time.Now(), i18n.Text{DE: "Webhook-DE", EN: "webhook-EN"})
	}); err != nil {
		t.Fatal(err)
	}
	st.Log("INFO", rec.Domain, i18n.Text{DE: "Ereignis-DE", EN: "event-EN"})

	get := func(path, lang string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Body.String()
	}
	de := []string{"Fehler-DE", "Webhook-DE", "Ereignis-DE"}
	en := []string{"error-EN", "webhook-EN", "event-EN"}
	for lang, want := range map[string][2][]string{"de": {de, en}, "en": {en, de}} {
		body := get("/", lang)
		for _, s := range want[0] {
			if !strings.Contains(body, s) {
				t.Errorf("%s: %q missing", lang, s)
			}
		}
		for _, s := range want[1] {
			if strings.Contains(body, s) {
				t.Errorf("%s: unexpected %q", lang, s)
			}
		}
	}
	if got := get("/ui/domains/a-example/fullchain.pem", "en"); !strings.Contains(got, "No certificate available yet") {
		t.Errorf("en download error = %q", got)
	}
	if got := get("/ui/domains/a-example/fullchain.pem", "de"); !strings.Contains(got, "Noch kein Zertifikat vorhanden") {
		t.Errorf("de download error = %q", got)
	}
}

func TestDownloadDependsOnFilesNotStatus(t *testing.T) {
	h, st := newTestServer(t)
	rec, err := st.Add(store.DomainRecord{Domain: "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	code := func() int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/certs/a-example/fullchain.pem", nil))
		return w.Code
	}
	if got := code(); got != http.StatusNotFound {
		t.Fatalf("without certificate: %d", got)
	}
	if err := st.SaveCertFiles(rec.ID, []byte("CERT"), []byte("KEY")); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"valid", "renewing", "error"} {
		_ = st.Update(rec.ID, func(d *store.DomainRecord) { d.Status = status })
		if got := code(); got != http.StatusOK {
			t.Fatalf("status %s: %d", status, got)
		}
	}
}
