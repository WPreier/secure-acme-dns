// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/i18n"
	"github.com/WPreier/secure-acme-dns/internal/localca"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

//go:embed templates/index.html
var templateFS embed.FS

// Server serves the internal web dashboard and JSON REST API.
type Server struct {
	cfg          config.Config
	store        *store.Store
	manager      *acmeclient.Manager
	ca           *localca.CA
	allowedNets  []*net.IPNet
	tmpl         *template.Template
	mux          *http.ServeMux
	csrf         *http.CrossOriginProtection
}

// NewServer creates a new web & API HTTP server.
func NewServer(cfg config.Config, st *store.Store, mgr *acmeclient.Manager, ca *localca.CA) (*Server, error) {
	tmpl, err := template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse web template: %w", err)
	}
	nets, err := parseAllowedCIDRs(cfg.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:         cfg,
		store:       st,
		manager:     mgr,
		ca:          ca,
		allowedNets: nets,
		tmpl:        tmpl,
		mux:         http.NewServeMux(),
		csrf:        http.NewCrossOriginProtection(),
	}
	s.routes()
	return s, nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Handler returns the root HTTP handler wrapped with logging, CIDR allowlist, optional proxy HMAC, and CSRF protection.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		clientCN := "-"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			clientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}

		if len(s.allowedNets) > 0 && !s.isIPAllowed(r.RemoteAddr) {
			log.Printf("[http] BLOCKED remote=%s method=%s path=%s reason=ip_not_in_allowed_cidrs", r.RemoteAddr, r.Method, r.URL.Path)
			http.Error(w, resolveLang(w, r).ErrIPNotAllowed, http.StatusForbidden)
			return
		}
		if s.cfg.ProxyHMACSecret != "" && r.URL.Path != "/healthz" {
			if !s.verifyProxyHMAC(r) {
				log.Printf("[http] BLOCKED remote=%s method=%s path=%s reason=invalid_proxy_hmac", r.RemoteAddr, r.Method, r.URL.Path)
				http.Error(w, resolveLang(w, r).ErrProxyHMAC, http.StatusForbidden)
				return
			}
		}

		// Browsers attach Basic Auth and client certificates to requests from foreign pages too.
		if err := s.csrf.Check(r); err != nil {
			log.Printf("[http] BLOCKED remote=%s method=%s path=%s reason=cross_origin_request", r.RemoteAddr, r.Method, r.URL.Path)
			http.Error(w, resolveLang(w, r).ErrCrossOrigin, http.StatusForbidden)
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		s.mux.ServeHTTP(rec, r)
		log.Printf("[http] %d %s %s remote=%s mtls_cn=%s dur=%s",
			rec.status, r.Method, r.URL.Path, r.RemoteAddr, clientCN, time.Since(start).Round(time.Millisecond))
	})
}

func (s *Server) isIPAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, n := range s.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) verifyProxyHMAC(r *http.Request) bool {
	tsStr := strings.TrimSpace(r.Header.Get("X-Proxy-Time"))
	sig := strings.TrimSpace(r.Header.Get("X-Proxy-Signature"))
	if tsStr == "" || !strings.HasPrefix(sig, "sha256=") {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	if math.Abs(float64(time.Now().Unix()-ts)) > 60 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.ProxyHMACSecret))
	mac.Write([]byte(r.Method + "\n" + r.URL.Path + "\n" + tsStr))
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) == 1
}

func parseAllowedCIDRs(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("ungültige IP in allowed_cidrs: %q", raw)
			}
			if ip.To4() != nil {
				raw += "/32"
			} else {
				raw += "/128"
			}
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("ungültiges CIDR in allowed_cidrs: %q: %w", raw, err)
		}
		out = append(out, ipNet)
	}
	return out, nil
}

func (s *Server) routes() {
	// Health endpoint (no auth required)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
			"env":    s.cfg.ACMEEnv,
			"zone":   s.cfg.Zone,
		})
	})

	// Internal Web UI (optional Basic Auth)
	s.mux.HandleFunc("GET /", s.withUIAuth(s.handleIndex))
	s.mux.HandleFunc("POST /ui/domains", s.withUIAuth(s.handleUIAddDomain))
	s.mux.HandleFunc("POST /ui/domains/{id}/renew", s.withUIAuth(s.handleUIRenew))
	s.mux.HandleFunc("POST /ui/domains/{id}/delete", s.withUIAuth(s.handleUIDelete))
	s.mux.HandleFunc("POST /ui/domains/{id}/test-webhook", s.withUIAuth(s.handleUITestWebhook))
	s.mux.HandleFunc("GET /ui/domains/{id}/check-cname", s.withUIAuth(s.handleUICheckCNAME))
	s.mux.HandleFunc("GET /ui/domains/{id}/fullchain.pem", s.withUIAuth(s.handleDownloadFullchain))
	s.mux.HandleFunc("GET /ui/domains/{id}/privkey.pem", s.withUIAuth(s.handleDownloadPrivkey))
	s.mux.HandleFunc("GET /ui/ca/root.crt", s.withUIAuth(s.handleCARootDownload))
	s.mux.HandleFunc("POST /ui/ca/generate", s.withUIAuth(s.handleUICAGenerate))

	// REST API for internal apps (optional Bearer Token Auth)
	s.mux.HandleFunc("GET /api/v1/certs", s.withAPIAuth(s.handleAPIList))
	s.mux.HandleFunc("POST /api/v1/certs", s.withAPIAuth(s.handleAPIAdd))
	s.mux.HandleFunc("GET /api/v1/certs/{id}", s.withAPIAuth(s.handleAPIGet))
	s.mux.HandleFunc("PUT /api/v1/certs/{id}", s.withAPIAuth(s.handleAPIUpdate))
	s.mux.HandleFunc("DELETE /api/v1/certs/{id}", s.withAPIAuth(s.handleAPIDelete))
	s.mux.HandleFunc("POST /api/v1/certs/{id}/renew", s.withAPIAuth(s.handleAPIRenew))
	s.mux.HandleFunc("GET /api/v1/certs/{id}/check-cname", s.withAPIAuth(s.handleAPICheckCNAME))
	s.mux.HandleFunc("POST /api/v1/certs/{id}/test-webhook", s.withAPIAuth(s.handleAPITestWebhook))
	s.mux.HandleFunc("GET /api/v1/certs/{id}/fullchain.pem", s.withAPIAuth(s.handleDownloadFullchain))
	s.mux.HandleFunc("GET /api/v1/certs/{id}/privkey.pem", s.withAPIAuth(s.handleDownloadPrivkey))

	// Internal CA & Self-Signed Certificate API
	s.mux.HandleFunc("GET /api/v1/ca/root.crt", s.handleCARootDownload)
	s.mux.HandleFunc("POST /api/v1/ca/issue", s.withAPIAuth(s.handleAPICAIssue))
	s.mux.HandleFunc("POST /api/v1/ca/selfsigned", s.withAPIAuth(s.handleAPICASelfSigned))
}

func (s *Server) withUIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.UIUser != "" || s.cfg.UIPass != "" {
			u, p, ok := r.BasicAuth()
			uOK := subtle.ConstantTimeCompare([]byte(u), []byte(s.cfg.UIUser)) == 1
			pOK := subtle.ConstantTimeCompare([]byte(p), []byte(s.cfg.UIPass)) == 1
			if !ok || !uOK || !pOK {
				w.Header().Set("WWW-Authenticate", `Basic realm="acme-dns-service"`)
				http.Error(w, resolveLang(w, r).ErrLoginRequired, http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.APIToken != "" {
			auth := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(auth, prefix) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer token"})
				return
			}
			tok := strings.TrimPrefix(auth, prefix)
			if subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.APIToken)) != 1 {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid token"})
				return
			}
		}
		next(w, r)
	}
}

type uiDomainView struct {
	store.DomainRecord
	ChallengeNames []string
	ExpectedTarget string
	DaysLeft       int
	HasCert        bool
	NotAfterStr    string
	ErrorMsg       string
	WebhookMsg     string
}

type uiLogView struct {
	store.LogEntry
	Msg string
}

type uiPageData struct {
	T                  uiText
	Env                string
	IsProd             bool
	HasRenewing        bool
	Zone               string
	NSHost             string
	CheckIntervalHours int
	RenewBeforeDays    int
	CARootValidUntil   string
	Flash              string
	FlashKind          string
	Domains            []uiDomainView
	Logs               []uiLogView
	CountTotal         int
	CountValid         int
	CountError         int
	GeneratedCert      *localca.IssuedCert
}

func (s *Server) buildPageData(t uiText, flashKind, flashMsg string, generated *localca.IssuedCert) uiPageData {
	now := time.Now().UTC()
	recs := s.store.List()
	views := make([]uiDomainView, 0, len(recs))
	validCount, errCount := 0, 0
	hasRenewing := false
	for _, rec := range recs {
		seenChal := make(map[string]bool)
		var chalNames []string
		for _, n := range rec.AllNames() {
			cn := acmeclient.ChallengeRecordName(n)
			if !seenChal[cn] {
				seenChal[cn] = true
				chalNames = append(chalNames, cn)
			}
		}
		v := uiDomainView{
			DomainRecord:   rec,
			ChallengeNames: chalNames,
			ExpectedTarget: s.manager.ChallengeTarget(rec.Subdomain),
			ErrorMsg:       rec.ErrorText().In(t.LangCode),
			WebhookMsg:     rec.WebhookText().In(t.LangCode),
		}
		if !rec.NotAfter.IsZero() {
			v.HasCert = true
			v.DaysLeft = int(rec.NotAfter.Sub(now).Hours() / 24)
			v.NotAfterStr = rec.NotAfter.Local().Format("02.01.2006 15:04")
		}
		switch rec.Status {
		case "valid":
			validCount++
		case "error":
			errCount++
		case "renewing":
			hasRenewing = true
		}
		views = append(views, v)
	}

	entries := s.store.Logs()
	logs := make([]uiLogView, 0, len(entries))
	for _, e := range entries {
		logs = append(logs, uiLogView{LogEntry: e, Msg: e.Text().In(t.LangCode)})
	}

	caValid := ""
	if s.ca != nil {
		caValid = s.ca.RootNotAfter().Local().Format("02.01.2006")
	}

	return uiPageData{
		T:                  t,
		Env:                strings.ToUpper(s.cfg.ACMEEnv),
		IsProd:             s.cfg.ACMEEnv == config.EnvProduction,
		HasRenewing:        hasRenewing,
		Zone:               s.cfg.Zone,
		NSHost:             s.cfg.NSHost,
		CheckIntervalHours: s.cfg.CheckIntervalHours,
		RenewBeforeDays:    s.cfg.RenewBeforeDays,
		CARootValidUntil:   caValid,
		Flash:              flashMsg,
		FlashKind:          flashKind,
		Domains:            views,
		Logs:               logs,
		CountTotal:         len(views),
		CountValid:         validCount,
		CountError:         errCount,
		GeneratedCert:      generated,
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	t := resolveLang(w, r)
	data := s.buildPageData(t, r.URL.Query().Get("kind"), r.URL.Query().Get("msg"), nil)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.Execute(w, data)
}

func (s *Server) handleUIAddDomain(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	if err := r.ParseForm(); err != nil {
		redirectFlash(w, r, "error", t.MsgInvalidForm)
		return
	}
	domain := strings.TrimSpace(r.FormValue("domain"))
	sub := strings.TrimSpace(r.FormValue("subdomain"))
	whURL := strings.TrimSpace(r.FormValue("webhook_url"))
	whSecret := strings.TrimSpace(r.FormValue("webhook_secret"))
	sansRaw := strings.TrimSpace(r.FormValue("sans"))

	var sans []string
	if sansRaw != "" {
		for _, part := range strings.Split(sansRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				sans = append(sans, p)
			}
		}
	}

	rec, err := s.store.Add(store.DomainRecord{
		Domain:        domain,
		SANs:          sans,
		Subdomain:     sub,
		WebhookURL:    whURL,
		WebhookSecret: whSecret,
	})
	if err != nil {
		redirectFlash(w, r, "error", t.MsgAddError+i18n.ErrText(err).In(t.LangCode))
		return
	}
	s.store.Log("INFO", rec.Domain, i18n.Sprintf("Domain angelegt (CNAME-Ziel: %s)", "Domain added (CNAME target: %s)", s.manager.ChallengeTarget(rec.Subdomain)))
	redirectFlash(w, r, "ok", fmt.Sprintf(t.MsgDomainAddedFmt,
		rec.Domain, acmeclient.ChallengeRecordName(rec.Domain), s.manager.ChallengeTarget(rec.Subdomain)))
}

func (s *Server) handleUIRenew(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if err != nil {
		redirectFlash(w, r, "error", t.MsgDomainNotFound)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_ = s.manager.IssueOrRenew(ctx, id)
	}()
	redirectFlash(w, r, "ok", fmt.Sprintf(t.MsgRenewStartedFmt, rec.Domain))
}

func (s *Server) handleUIDelete(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		redirectFlash(w, r, "error", t.MsgDeleteError+i18n.ErrText(err).In(t.LangCode))
		return
	}
	s.store.Log("INFO", id, i18n.Text{DE: "Domain gelöscht", EN: "Domain deleted"})
	redirectFlash(w, r, "ok", t.MsgDomainDeleted)
}

func (s *Server) handleUITestWebhook(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.manager.TestWebhook(ctx, id); err != nil {
		redirectFlash(w, r, "error", t.MsgWebhookError+i18n.ErrText(err).In(t.LangCode))
		return
	}
	redirectFlash(w, r, "ok", t.MsgWebhookOK)
}

func (s *Server) handleUICheckCNAME(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := s.manager.CheckCNAME(ctx, id)
	if err != nil {
		redirectFlash(w, r, "error", t.MsgDomainNotFound)
		return
	}
	kind := "ok"
	if !res.OK {
		kind = "error"
	}
	redirectFlash(w, r, kind, res.Text().In(t.LangCode))
}

func (s *Server) handleUICAGenerate(w http.ResponseWriter, r *http.Request) {
	t := resolveLang(w, r)
	if s.ca == nil {
		redirectFlash(w, r, "error", t.MsgCANotInit)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectFlash(w, r, "error", t.MsgInvalidForm)
		return
	}
	cn := strings.TrimSpace(r.FormValue("common_name"))
	namesRaw := strings.TrimSpace(r.FormValue("names"))
	mode := strings.TrimSpace(r.FormValue("mode")) // ca-server, ca-client, selfsigned
	days, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("valid_days")))

	var dnsNames, ips []string
	if namesRaw != "" {
		for _, tok := range strings.Split(namesRaw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if net.ParseIP(tok) != nil {
				ips = append(ips, tok)
			} else {
				dnsNames = append(dnsNames, tok)
			}
		}
	}

	req := localca.IssueRequest{
		CommonName: cn,
		DNSNames:   dnsNames,
		IPs:        ips,
		ValidDays:  days,
		IsClient:   mode == "ca-client",
	}

	var issued localca.IssuedCert
	var err error
	if mode == "selfsigned" {
		issued, err = localca.GenerateSelfSigned(req)
	} else {
		issued, err = s.ca.Issue(req)
	}
	if err != nil {
		redirectFlash(w, r, "error", t.MsgCertCreateError+i18n.ErrText(err).In(t.LangCode))
		return
	}
	s.store.Log("INFO", issued.CommonName, i18n.Sprintf("Internes Zertifikat erstellt (%s, gültig bis %s)", "Internal certificate created (%s, valid until %s)", mode, issued.NotAfter.Format("2006-01-02")))

	data := s.buildPageData(t, "ok", fmt.Sprintf(t.MsgCertCreatedFmt, issued.CommonName), &issued)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.Execute(w, data)
}

func (s *Server) handleCARootDownload(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		http.Error(w, resolveLang(w, r).ErrCAUnavailable, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="acme-dns-internal-ca.crt"`)
	_, _ = w.Write(s.ca.RootCertPEM())
}

// --- REST API Handlers ---

type apiAddRequest struct {
	ID            string   `json:"id"`
	Domain        string   `json:"domain"`
	SANs          []string `json:"sans"`
	Subdomain     string   `json:"subdomain"`
	WebhookURL    string   `json:"webhook_url"`
	WebhookSecret string   `json:"webhook_secret"`
}

type apiCertResponse struct {
	store.DomainRecord
	ChallengeName  string `json:"challenge_name"`
	ExpectedTarget string `json:"expected_target"`
}

func (s *Server) toAPIResp(rec store.DomainRecord) apiCertResponse {
	rec.WebhookSecret = "" // Never expose secret in GET responses.
	return apiCertResponse{
		DomainRecord:   rec,
		ChallengeName:  acmeclient.ChallengeRecordName(rec.Domain),
		ExpectedTarget: s.manager.ChallengeTarget(rec.Subdomain),
	}
}

func (s *Server) handleAPIList(w http.ResponseWriter, r *http.Request) {
	recs := s.store.List()
	out := make([]apiCertResponse, 0, len(recs))
	for _, rec := range recs {
		out = append(out, s.toAPIResp(rec))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAPIAdd(w http.ResponseWriter, r *http.Request) {
	var req apiAddRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	rec, err := s.store.Add(store.DomainRecord{
		ID:            req.ID,
		Domain:        req.Domain,
		SANs:          req.SANs,
		Subdomain:     req.Subdomain,
		WebhookURL:    req.WebhookURL,
		WebhookSecret: req.WebhookSecret,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.store.Log("INFO", rec.Domain, i18n.Text{DE: "Domain über API angelegt", EN: "Domain added via API"})
	writeJSON(w, http.StatusCreated, s.toAPIResp(rec))
}

func (s *Server) handleAPIGet(w http.ResponseWriter, r *http.Request) {
	rec, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, s.toAPIResp(rec))
}

type apiUpdateRequest struct {
	WebhookURL    *string `json:"webhook_url"`
	WebhookSecret *string `json:"webhook_secret"`
}

func (s *Server) handleAPIUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req apiUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	err := s.store.Update(id, func(d *store.DomainRecord) {
		if req.WebhookURL != nil {
			d.WebhookURL = strings.TrimSpace(*req.WebhookURL)
		}
		if req.WebhookSecret != nil {
			d.WebhookSecret = strings.TrimSpace(*req.WebhookSecret)
		}
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	updated, _ := s.store.Get(id)
	s.store.Log("INFO", updated.Domain, i18n.Text{DE: "Webhook-Konfiguration über API aktualisiert", EN: "Webhook configuration updated via API"})
	writeJSON(w, http.StatusOK, s.toAPIResp(updated))
}

func (s *Server) handleAPIDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	s.store.Log("INFO", id, i18n.Text{DE: "Domain über API gelöscht", EN: "Domain deleted via API"})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleAPIRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if r.URL.Query().Get("sync") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()
		if err := s.manager.IssueOrRenew(ctx, id); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		updated, _ := s.store.Get(id)
		writeJSON(w, http.StatusOK, s.toAPIResp(updated))
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_ = s.manager.IssueOrRenew(ctx, id)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "renewing",
		"id":     rec.ID,
		"domain": rec.Domain,
	})
}

func (s *Server) handleAPICheckCNAME(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := s.manager.CheckCNAME(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAPITestWebhook(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.manager.TestWebhook(ctx, r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAPICAIssue(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "internal CA unavailable"})
		return
	}
	var req localca.IssueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	issued, err := s.ca.Issue(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.store.Log("INFO", issued.CommonName, i18n.Text{DE: "Internes CA-Zertifikat über API ausgestellt", EN: "Internal CA certificate issued via API"})
	writeJSON(w, http.StatusCreated, issued)
}

func (s *Server) handleAPICASelfSigned(w http.ResponseWriter, r *http.Request) {
	var req localca.IssueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	issued, err := localca.GenerateSelfSigned(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.store.Log("INFO", issued.CommonName, i18n.Text{DE: "Selbstsigniertes Zertifikat über API erstellt", EN: "Self-signed certificate created via API"})
	writeJSON(w, http.StatusCreated, issued)
}

func (s *Server) handleDownloadFullchain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	chainPEM, _, err := s.store.ReadCertFiles(id)
	if err != nil {
		http.Error(w, resolveLang(w, r).ErrNoCert, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-fullchain.pem"`, id))
	_, _ = w.Write(chainPEM)
}

func (s *Server) handleDownloadPrivkey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, keyPEM, err := s.store.ReadCertFiles(id)
	if err != nil {
		http.Error(w, resolveLang(w, r).ErrNoKey, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-privkey.pem"`, id))
	_, _ = w.Write(keyPEM)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func redirectFlash(w http.ResponseWriter, r *http.Request, kind, msg string) {
	q := r.URL.Query()
	q.Set("kind", kind)
	q.Set("msg", msg)
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}
