// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acmeclient"
	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/dns01"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/web"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

var version = "0.0.12"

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

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("Datenspeicher öffnen fehlgeschlagen: %v", err)
	}

	dnsSrv := dns01.NewServer(cfg.Zone, cfg.NSHost, cfg.NSIP, cfg.SOAEmail)
	if err := dnsSrv.Start(cfg.DNSListen); err != nil {
		log.Fatalf("DNS-Server auf %s starten fehlgeschlagen: %v", cfg.DNSListen, err)
	}
	log.Printf("DNS-01 Responder aktiv auf %s (Zone %s, NS %s)", cfg.DNSListen, cfg.Zone, cfg.NSHost)

	whSender := webhook.NewSender()
	mgr := acmeclient.NewManager(cfg, st, dnsSrv, whSender)

	webSrv, err := web.NewServer(cfg, st, mgr)
	if err != nil {
		log.Fatalf("Web-Server initialisieren fehlgeschlagen: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.HTTPListen,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mgr.StartScheduler(ctx)
	st.Log("INFO", "", "acme-dns-service gestartet ("+cfg.ACMEEnv+", Zone "+cfg.Zone+")")

	go func() {
		log.Printf("Interne Webseite & API aktiv auf http://%s (ACME: %s)", cfg.HTTPListen, cfg.ACMEEnv)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP-Server Fehler: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("Beende acme-dns-service...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = dnsSrv.Shutdown(shutdownCtx)
}
