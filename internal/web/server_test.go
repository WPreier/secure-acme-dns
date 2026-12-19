// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/dns01"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

func TestWebAndAPI(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.APIToken = "test-token"
	cfg.UIUser = "admin"
	cfg.UIPass = "secret"

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	mgr := acmeclient.NewManager(cfg, st, dnsSrv, webhook.NewSender())
	srv, err := NewServer(cfg, st, mgr)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Health check works without auth
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}

	// 2. API rejects missing token
	req = httptest.NewRequest(http.MethodGet, "/api/v1/certs", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 3. API creates domain with valid token
	body := bytes.NewBufferString(`{"domain":"app1.wmd.at","subdomain":"app1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/certs", body)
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
	if created.ChallengeName != "_acme-challenge.app1.wmd.at." || created.ExpectedTarget != "app1.acme.wmd.at." {
		t.Fatalf("unexpected CNAME fields: %+v", created)
	}

	// 3b. API updates webhook URL without deleting domain
	updBody := bytes.NewBufferString(`{"webhook_url":"https://intern.wmd.at/hook","webhook_secret":"s3cr3t"}`)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/certs/"+created.ID, updBody)
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://intern.wmd.at/hook") {
		t.Fatalf("expected 200 on PUT update, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Web UI requires Basic Auth and renders dashboard
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on UI without auth, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "app1.wmd.at") {
		t.Fatalf("UI render failed: code=%d", rec.Code)
	}
}
