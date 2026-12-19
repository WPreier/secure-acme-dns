// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

//go:embed templates/index.html
var templateFS embed.FS

// Server serves the internal web dashboard and JSON REST API.
type Server struct {
	cfg     config.Config
	store   *store.Store
	manager *acmeclient.Manager
	tmpl    *template.Template
	mux     *http.ServeMux
}

// NewServer creates a new web & API HTTP server.
func NewServer(cfg config.Config, st *store.Store, mgr *acmeclient.Manager) (*Server, error) {
	tmpl, err := template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse web template: %w", err)
	}
	s := &Server{
		cfg:     cfg,
		store:   st,
		manager: mgr,
		tmpl:    tmpl,
		mux:     http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.mux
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
}

func (s *Server) withUIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.UIUser != "" || s.cfg.UIPass != "" {
			u, p, ok := r.BasicAuth()
			uOK := subtle.ConstantTimeCompare([]byte(u), []byte(s.cfg.UIUser)) == 1
			pOK := subtle.ConstantTimeCompare([]byte(p), []byte(s.cfg.UIPass)) == 1
			if !ok || !uOK || !pOK {
				w.Header().Set("WWW-Authenticate", `Basic realm="acme-dns-service"`)
				http.Error(w, "Anmeldung erforderlich", http.StatusUnauthorized)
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
}

type uiPageData struct {
	Env                string
	IsProd             bool
	HasRenewing        bool
	Zone               string
	NSHost             string
	CheckIntervalHours int
	RenewBeforeDays    int
	Flash              string
	FlashKind          string
	Domains            []uiDomainView
	Logs               []store.LogEntry
	CountTotal         int
	CountValid         int
	CountError         int
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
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

	data := uiPageData{
		Env:                strings.ToUpper(s.cfg.ACMEEnv),
		IsProd:             s.cfg.ACMEEnv == config.EnvProduction,
		HasRenewing:        hasRenewing,
		Zone:               s.cfg.Zone,
		NSHost:             s.cfg.NSHost,
		CheckIntervalHours: s.cfg.CheckIntervalHours,
		RenewBeforeDays:    s.cfg.RenewBeforeDays,
		Flash:              r.URL.Query().Get("msg"),
		FlashKind:          r.URL.Query().Get("kind"),
		Domains:            views,
		Logs:               s.store.Logs(),
		CountTotal:         len(views),
		CountValid:         validCount,
		CountError:         errCount,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.Execute(w, data)
}

func (s *Server) handleUIAddDomain(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		redirectFlash(w, r, "error", "Ungültiges Formular")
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
		redirectFlash(w, r, "error", "Fehler beim Anlegen: "+err.Error())
		return
	}
	s.store.Log("INFO", rec.Domain, fmt.Sprintf("Domain angelegt (CNAME-Ziel: %s)", s.manager.ChallengeTarget(rec.Subdomain)))
	redirectFlash(w, r, "ok", fmt.Sprintf("Domain %s angelegt. CNAME setzen: %s -> %s",
		rec.Domain, acmeclient.ChallengeRecordName(rec.Domain), s.manager.ChallengeTarget(rec.Subdomain)))
}

func (s *Server) handleUIRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if err != nil {
		redirectFlash(w, r, "error", "Domain nicht gefunden")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		_ = s.manager.IssueOrRenew(ctx, id)
	}()
	redirectFlash(w, r, "ok", fmt.Sprintf("Erneuerung für %s wurde im Hintergrund gestartet. Seite in einigen Sekunden neu laden.", rec.Domain))
}

func (s *Server) handleUIDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		redirectFlash(w, r, "error", "Löschen fehlgeschlagen: "+err.Error())
		return
	}
	s.store.Log("INFO", id, "Domain gelöscht")
	redirectFlash(w, r, "ok", "Domain gelöscht.")
}

func (s *Server) handleUITestWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.manager.TestWebhook(ctx, id); err != nil {
		redirectFlash(w, r, "error", "Test-Webhook fehlgeschlagen: "+err.Error())
		return
	}
	redirectFlash(w, r, "ok", "Test-Webhook erfolgreich gesendet.")
}

func (s *Server) handleUICheckCNAME(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := s.manager.CheckCNAME(ctx, id)
	if err != nil {
		redirectFlash(w, r, "error", err.Error())
		return
	}
	if res.OK {
		redirectFlash(w, r, "ok", res.Message)
	} else {
		redirectFlash(w, r, "error", res.Message)
	}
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
	s.store.Log("INFO", rec.Domain, "Domain über API angelegt")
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
	s.store.Log("INFO", updated.Domain, "Webhook-Konfiguration über API aktualisiert")
	writeJSON(w, http.StatusOK, s.toAPIResp(updated))
}

func (s *Server) handleAPIDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	s.store.Log("INFO", id, "Domain über API gelöscht")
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
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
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
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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

func (s *Server) handleDownloadFullchain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	chainPEM, _, err := s.store.ReadCertFiles(id)
	if err != nil {
		http.Error(w, "Noch kein Zertifikat vorhanden", http.StatusNotFound)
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
		http.Error(w, "Noch kein Schlüssel vorhanden", http.StatusNotFound)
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
