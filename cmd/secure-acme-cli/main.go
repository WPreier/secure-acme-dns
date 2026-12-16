// SPDX-License-Identifier: Apache-2.0

// Command secure-acme-cli is a client of the local Unix socket only.
package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/crainfo"
	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

type reply struct {
	ID     string          `json:"order_id"`
	Code   int             `json:"http_status"`
	Result protocol.Result `json:"result"`
}

func order(command, dir, arg string) (reply, error) {
	client, err := webhook.Client(filepath.Join(dir, webhook.Socket))
	if err != nil {
		return reply{}, err
	}
	var id string
	var res *http.Response
	if command == "renew" {
		r := protocol.Request{Version: 1, Profile: arg, ID: protocol.NewID(), At: time.Now().UTC().Format(time.RFC3339Nano)}
		if !r.Valid() {
			return reply{}, os.ErrInvalid
		}
		data, err := json.Marshal(r)
		if err != nil {
			return reply{}, err
		}
		id = r.ID
		res, err = client.Post("http://localhost/v1/renew", "application/json", bytes.NewReader(data))
		if err != nil {
			return reply{ID: id}, err
		}
	} else {
		id = arg
		if !protocol.ValidID(id) {
			return reply{}, os.ErrInvalid
		}
		res, err = client.Get("http://localhost/v1/orders/" + id)
		if err != nil {
			return reply{ID: id}, err
		}
	}
	defer res.Body.Close()
	out := reply{ID: id, Code: res.StatusCode}
	if !protocol.JSONContent(res.Header) || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
		jsonstrict.Read(res.Body, &out.Result, 4096) != nil || !out.Result.Valid() {
		return reply{ID: id}, os.ErrInvalid
	}
	return out, nil
}

func run(args []string) int {
	if text, ok := crainfo.Command(args); ok {
		if _, err := os.Stdout.Write(text); err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 3 && (args[0] == "renew" || args[0] == "status") {
		out, err := order(args[0], args[1], args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Kein bestätigtes Ergebnis. Socket und Eingaben prüfen.")
			if out.ID != "" {
				fmt.Fprintln(os.Stderr, "Status abgleichen, Auftrags-ID:", out.ID)
			}
			return 1
		}
		data, err := json.Marshal(out)
		if err != nil {
			return 1
		}
		fmt.Println(string(data))
		if out.Code >= 400 || out.Result.Error != "" || out.Result.State == "outcome_unknown" || out.Result.State == "failed" {
			return 1
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "Aufruf: secure-acme-cli renew LABOR PROFIL | status LABOR AUFTRAGS-ID | version | cra-info [--json] | sbom | licenses | vex")
	return 2
}

func main() { os.Exit(run(os.Args[1:])) }
