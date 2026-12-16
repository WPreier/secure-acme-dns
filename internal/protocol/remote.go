// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/policy"
)

const IssuerAddr = "127.0.0.1:19443"

// All identity checks use a fresh handshake or a fresh SO_PEERCRED lookup.
// Do not let net/http emit peer names or parser errors in diagnostics.
func Server(handler http.Handler) *http.Server {
	var active atomic.Int32
	s := &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(conn net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if active.Add(1) > 32 {
					conn.Close()
				}
			case http.StateClosed, http.StateHijacked:
				active.Add(-1)
			}
		},
	}
	s.SetKeepAlivesEnabled(false)
	return s
}

func PrivateHandler(s Issuer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, code := Delivery{Result: Result{Error: "DENIED"}}, 403
		defer func() { Write(w, code, out) }()
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 ||
			r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 ||
			r.TLS.PeerCertificates[0].VerifyHostname(policy.AgentName) != nil || r.RequestURI != r.URL.Path {
			return
		}
		id, lookup := strings.CutPrefix(r.URL.Path, "/orders/")
		if r.Method == "GET" && lookup && ValidID(id) && r.ContentLength == 0 {
			out, code = s.Lookup(r.Context(), id)
			return
		}
		if r.Method != "POST" || !JSONContent(r.Header) {
			return
		}
		switch r.URL.Path {
		case "/accept":
			var sub Submission
			if jsonstrict.Read(r.Body, &sub, MaxRequest) != nil {
				return
			}
			out.Result, code = s.Submit(r.Context(), sub)
		case "/activate":
			var ack Receipt
			if jsonstrict.Read(r.Body, &ack, MaxRequest) != nil {
				return
			}
			out.Result, code = s.Activate(r.Context(), ack)
		}
	})
}

type Remote struct{ client *http.Client }

func NewRemote(cfg *tls.Config) *Remote {
	return &Remote{client: &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: cfg, DisableCompression: true,
			MaxResponseHeaderBytes: 8192, MaxConnsPerHost: 8},
	}}
}

func (r *Remote) call(ctx context.Context, path string, body any) (Delivery, int) {
	fail := Delivery{Result: Result{Error: "UNAVAILABLE"}}
	method := "GET"
	var buf []byte
	if body != nil {
		method = "POST"
		var err error
		buf, err = json.Marshal(body)
		if err != nil {
			return fail, 503
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+IssuerAddr+path, bytes.NewReader(buf))
	if err != nil {
		return fail, 503
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return fail, 503
	}
	defer resp.Body.Close()
	var out Delivery
	if !JSONContent(resp.Header) || jsonstrict.Read(resp.Body, &out, 96<<10) != nil || !out.Result.Valid() ||
		(len(out.Chain) > 0 && (method != "GET" || out.Result.State != "finalized")) {
		return fail, 503
	}
	switch resp.StatusCode {
	case 200, 202:
		if out.Result.Error != "" || out.Result.State == "" {
			return fail, 503
		}
	case 400, 403, 404, 409, 429, 503:
		if out.Result.Error == "" {
			return fail, 503
		}
	default:
		return fail, 503
	}
	return out, resp.StatusCode
}

func (r *Remote) Submit(ctx context.Context, sub Submission) (Result, int) {
	d, code := r.call(ctx, "/accept", sub)
	return d.Result, code
}
func (r *Remote) Lookup(ctx context.Context, id string) (Delivery, int) {
	if !ValidID(id) {
		return Delivery{Result: Result{Error: "NOT_FOUND"}}, 404
	}
	return r.call(ctx, "/orders/"+id, nil)
}
func (r *Remote) Activate(ctx context.Context, ack Receipt) (Result, int) {
	d, code := r.call(ctx, "/activate", ack)
	return d.Result, code
}
