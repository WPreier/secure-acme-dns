//go:build integration

// SPDX-License-Identifier: Apache-2.0

// This suite runs the built binaries against local, disposable processes.
// There is no mocked DNS validation or fallback when a tool is missing.
package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/consumer"
	"github.com/WPreier/secure-acme-dns/internal/dnsserver"
	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

type fixture struct {
	dir    string
	p      policy.Profile
	client *http.Client
	dns    *net.Resolver
	roots  *x509.CertPool
}

func start(t *testing.T, kind string) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cmd := exec.CommandContext(ctx, "../../bin/secure-acme-lab", kind)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		if err := cmd.Wait(); err != nil {
			t.Error("lab process:", err)
		}
		cancel()
	})
	scan := bufio.NewScanner(stdout)
	if !scan.Scan() {
		t.Fatal("lab did not announce readiness")
	}
	dir := scan.Text()
	client, err := webhook.Client(filepath.Join(dir, webhook.Socket))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(filepath.Join(dir, "profile.json"))
	if err != nil || p.Consumer != kind || p.UID != uint32(os.Geteuid()) {
		t.Fatal("lab profile")
	}
	data, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(data) {
		t.Fatal("test CA root")
	}
	dns := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:8053")
	}}
	return &fixture{dir, p, client, dns, roots}
}

type reply struct {
	ID     string          `json:"order_id"`
	Code   int             `json:"http_status"`
	Result protocol.Result `json:"result"`
}

func (s *fixture) cli(t *testing.T, command, arg string, want int) reply {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "../../bin/secure-acme-cli", command, s.dir, arg)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	var r reply
	if jsonstrict.Decode(data, &r, 4096) != nil || !protocol.ValidID(r.ID) || !r.Result.Valid() || r.Code != want || err != nil {
		t.Fatalf("%s failed: HTTP %d, state %s, error %s (%v)", command, r.Code, r.Result.State, r.Result.Error, err)
	}
	return r
}

func (s *fixture) txt(t *testing.T) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	txt, err := s.dns.LookupTXT(ctx, s.p.Target)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return false
	}
	if err != nil || len(txt) != 1 || !dnsserver.ValidTXT(txt[0]) {
		t.Fatal("unexpected authoritative TXT answer")
	}
	return true
}

func (s *fixture) checkInfo(t *testing.T) {
	t.Helper()
	for path, media := range map[string]string{
		"cra-status": "application/json", "cra-vex": "application/json", "cra-sbom": "application/vnd.cyclonedx+json",
	} {
		res, err := s.client.Get("http://localhost/v1/" + path)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
		var info map[string]any
		if err != nil || res.StatusCode != 200 || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
			!strings.HasPrefix(res.Header.Get("Content-Type"), media) ||
			jsonstrict.Decode(data, &info, 64<<10) != nil {
			t.Fatalf("invalid %s", path)
		}
		for _, excluded := range []string{s.dir, s.p.ID, "lab.test", "127.0.0.1", "PRIVATE KEY", "account.key", "order_id"} {
			if bytes.Contains(data, []byte(excluded)) {
				t.Fatalf("unapproved data in %s", path)
			}
		}
		if path == "cra-status" {
			binary, err := os.ReadFile("../../bin/secure-acme-lab")
			product, ok := info["product"].(map[string]any)
			if err != nil || !ok || product["binary_sha256"] != identity.Fingerprint(binary) ||
				product["component"] != "secure-acme-lab" || product["version"] != "0.0.2" {
				t.Fatal("build identity")
			}
		} else {
			output, err := exec.CommandContext(t.Context(), "../../bin/secure-acme-cli", strings.TrimPrefix(path, "cra-")).Output()
			if err != nil || !bytes.Equal(data, output) {
				t.Fatalf("CLI and %s differ", path)
			}
		}
	}
}

func (s *fixture) issue(t *testing.T) *x509.Certificate {
	t.Helper()
	r := s.cli(t, "renew", s.p.ID, 202)
	if r.Result.State != "accepted" {
		t.Fatal("order not durably accepted")
	}
	present := false
	last := ""
	for deadline := time.Now().Add(20 * time.Second); ; {
		if time.Now().After(deadline) {
			t.Fatalf("timeout, last state %s", last)
		}
		if s.txt(t) {
			present = true
		}
		resp, err := s.client.Get("http://localhost/v1/orders/" + r.ID)
		if err != nil {
			t.Fatal(err)
		}
		var result protocol.Result
		err = jsonstrict.Read(resp.Body, &result, 4096)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !result.Valid() || result.Reference != r.Result.Reference {
			t.Fatalf("status HTTP %d: %v %s", resp.StatusCode, err, result.Error)
		}
		if last != result.State {
			last = result.State
			t.Log(last)
		}
		switch result.State {
		case "outcome_unknown", "failed", "activation_failed":
			t.Fatal("terminal state", result.State)
		case "activated":
			if !present || s.txt(t) {
				t.Fatal("missing DNS publication or cleanup")
			}
			if s.cli(t, "status", r.ID, 200).Result != result {
				t.Fatal("inconsistent status")
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", consumer.Address, &tls.Config{
				RootCAs: s.roots, ServerName: s.p.DNSName(), MinVersion: tls.VersionTLS13,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			cs := conn.ConnectionState()
			if cs.DidResume || len(cs.PeerCertificates) != 2 || len(cs.VerifiedChains) != 1 {
				t.Fatal("expected a fresh complete chain")
			}
			return cs.PeerCertificates[0]
		}
		<-time.After(150 * time.Millisecond)
	}
}

func TestLab(t *testing.T) {
	for _, kind := range []string{"nginx", "apache", "sedat"} {
		t.Run(kind, func(t *testing.T) {
			s := start(t, kind)
			s.checkInfo(t)
			if s.txt(t) {
				t.Fatal("nonempty initial DNS")
			}
			first := s.issue(t)
			if s.cli(t, "renew", s.p.ID, 200).Result.State != "not_due" || s.txt(t) {
				t.Fatal("premature renewal")
			}
			<-time.After(time.Until(identity.Due(first)) + 100*time.Millisecond)
			second := s.issue(t)
			if first.Equal(second) || first.SerialNumber.Cmp(second.SerialNumber) == 0 ||
				!second.NotAfter.After(first.NotAfter) || string(first.RawSubjectPublicKeyInfo) == string(second.RawSubjectPublicKeyInfo) {
				t.Fatal("no fresh key and certificate after renewal")
			}
			// Revoking the issuer pin immediately closes the local API.
			if err := os.Remove(filepath.Join(s.dir, policy.IssuerName+".pem")); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"orders/" + protocol.NewID(), "cra-status", "cra-sbom", "cra-vex"} {
				resp, err := s.client.Get("http://localhost/v1/" + path)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 403 {
					t.Fatal("revoked binding still usable")
				}
			}
		})
	}
}
