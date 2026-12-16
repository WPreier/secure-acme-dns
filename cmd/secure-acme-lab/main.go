// SPDX-License-Identifier: Apache-2.0

// Command secure-acme-lab runs one disposable Pebble experiment.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/WPreier/secure-acme-dns/internal/acme"
	"github.com/WPreier/secure-acme-dns/internal/crainfo"
	"github.com/WPreier/secure-acme-dns/internal/lab"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

func run() int {
	syscall.Umask(0077)
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(crainfo.Version)
		return 0
	}
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "Nur unprivilegiert in einer isolierten Laborumgebung starten.")
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) == 3 && os.Args[1] == "--worker" {
		var info http.Handler
		if os.Args[2] == "agent" {
			info = crainfo.Handler()
		}
		err := lab.Worker(ctx, os.Args[2], info)
		switch {
		case err == nil || ctx.Err() != nil:
			return 0
		case errors.Is(err, acme.ErrCA):
			fmt.Fprintln(os.Stderr, "Pebble nicht erreichbar oder unerwartete ACME-Antwort.")
		case errors.Is(err, store.ErrState):
			fmt.Fprintln(os.Stderr, "Zustand nicht verlässlich. Labor gesperrt.")
		case errors.Is(err, policy.ErrPolicy):
			fmt.Fprintln(os.Stderr, "Profil, Identität oder Uhr nicht freigegeben.")
		default:
			fmt.Fprintln(os.Stderr, "Lokaler Dienstfehler. Werkzeuge und freie Laborports prüfen.")
		}
		return 1
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Aufruf: secure-acme-lab nginx|apache|sedat")
		return 2
	}
	if err := lab.Run(ctx, os.Args[1]); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "Labor abgebrochen:", err)
		return 1
	}
	return 0
}

func main() { os.Exit(run()) }
