// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	secureacmedns "github.com/WPreier/secure-acme-dns"
	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/dns01"
	"github.com/WPreier/secure-acme-dns/internal/i18n"
	"github.com/WPreier/secure-acme-dns/internal/localca"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/web"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

var version = secureacmedns.Version()

func main() {
	cfgPath := flag.String("config", "config.json", "Pfad zur JSON-Konfigurationsdatei")
	showVersion := flag.Bool("version", false, "Version anzeigen und beenden")
	flag.Parse()

	if *showVersion {
		log.SetFlags(0)
		log.Printf("acme-dns-service %s", version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("Konfiguration laden fehlgeschlagen: %v", err)
	}

	if cfg.APIToken == "" {
		log.Printf("WARNUNG: api_token ist leer, die REST-API ist ohne Anmeldung erreichbar")
	}
	if cfg.UIUser == "" && cfg.UIPass == "" {
		log.Printf("WARNUNG: ui_user und ui_pass sind leer, die Webseite ist ohne Anmeldung erreichbar")
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("Datenspeicher öffnen fehlgeschlagen: %v", err)
	}

	ca, err := localca.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("Interne CA öffnen fehlgeschlagen: %v", err)
	}
	log.Printf("Interne Root-CA bereit (gültig bis %s)", ca.RootNotAfter().Format("2006-01-02"))

	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	if err := dnsSrv.Start(cfg.DNSListen); err != nil {
		log.Fatalf("DNS-Server auf %s starten fehlgeschlagen: %v", cfg.DNSListen, err)
	}
	log.Printf("DNS-01 Responder aktiv auf %s (Zone %s, NS %s)", cfg.DNSListen, cfg.Zone, cfg.NSHost)

	whSender := webhook.NewSender()
	mgr := acmeclient.NewManager(cfg, st, dnsSrv, whSender)

	webSrv, err := web.NewServer(cfg, st, mgr, ca)
	if err != nil {
		log.Fatalf("Web-Server initialisieren fehlgeschlagen: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.HTTPListen,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var certFile, keyFile string
	if cfg.TLSEnabled {
		certFile, keyFile = cfg.TLSCert, cfg.TLSKey
		if certFile == "" || keyFile == "" {
			if !cfg.TLSAuto {
				log.Fatalf("tls_enabled ist aktiv, aber weder tls_cert/tls_key noch tls_auto gesetzt")
			}
			dnsNames := []string{strings.TrimSuffix(cfg.NSHost, "."), "localhost"}
			ips := []string{"127.0.0.1"}
			if cfg.NSIP != "" {
				ips = append(ips, cfg.NSIP)
			}
			for _, extra := range cfg.TLSSANs {
				dnsNames = append(dnsNames, extra)
			}
			certFile, keyFile, err = ca.EnsureServerCert(dnsNames, ips)
			if err != nil {
				log.Fatalf("Automatisches Server-Zertifikat erzeugen fehlgeschlagen: %v", err)
			}
		}
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
		if cfg.TLSRequireClientCert {
			tlsCfg.ClientCAs = ca.RootCertPool()
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		httpSrv.TLSConfig = tlsCfg
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mgr.StartScheduler(ctx)
	st.Log("INFO", "", i18n.Sprintf("acme-dns-service %s gestartet (%s, Zone %s)", "acme-dns-service %s started (%s, zone %s)", version, cfg.ACMEEnv, cfg.Zone))

	go func() {
		if cfg.TLSEnabled {
			mode := "HTTPS/TLS 1.3"
			if cfg.TLSRequireClientCert {
				mode = "HTTPS/mTLS (Client-Zertifikat Pflicht)"
			}
			log.Printf("Interne Webseite & API aktiv auf https://%s (%s, ACME: %s)", cfg.HTTPListen, mode, cfg.ACMEEnv)
			if err := httpSrv.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				log.Fatalf("HTTPS-Server Fehler: %v", err)
			}
		} else {
			log.Printf("Interne Webseite & API aktiv auf http://%s (ACME: %s)", cfg.HTTPListen, cfg.ACMEEnv)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("HTTP-Server Fehler: %v", err)
			}
		}
	}()

	<-ctx.Done()
	log.Printf("Beende acme-dns-service...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = dnsSrv.Shutdown(shutdownCtx)
}
