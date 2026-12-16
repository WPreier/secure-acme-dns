// SPDX-License-Identifier: Apache-2.0

// Package lab runs a disposable, unprivileged fixture. DNS, Pebble, issuer,
// agent and TLS consumer are separate processes on the same lab account.
package lab

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acme"
	"github.com/WPreier/secure-acme-dns/internal/consumer"
	"github.com/WPreier/secure-acme-dns/internal/dnsserver"
	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/issuer"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/WPreier/secure-acme-dns/internal/webhook"
)

const (
	dnsPort    = 8053
	dnsAddress = "127.0.0.1:8053"
)

type supervisor struct {
	dir    string
	ctx    context.Context
	socket *net.UnixListener
	done   chan exit
	wg     sync.WaitGroup
}

type exit struct {
	role     string
	signaled bool
}

func (s *supervisor) start(role string, cmd *exec.Cmd) error {
	cmd.Dir = s.dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 8 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	s.wg.Go(func() {
		cmd.Wait()
		s.done <- exit{role, cmd.ProcessState != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signaled()}
	})
	return nil
}

func (s *supervisor) worker(role string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(s.ctx, exe, "--worker", role)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH")}
	if role == "agent" {
		f, err := s.socket.File()
		if err != nil {
			return err
		}
		defer f.Close()
		cmd.ExtraFiles = []*os.File{f}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd.Stdout, cmd.Stderr = w, os.Stderr
	err = s.start(role, cmd)
	w.Close()
	if err != nil {
		return err
	}
	r.SetReadDeadline(time.Now().Add(12 * time.Second))
	var ready [1]byte
	if _, err := io.ReadFull(r, ready[:]); err != nil || ready[0] != '1' {
		return fmt.Errorf("%s: Laborprozess ist nicht bereit", role)
	}
	return nil
}

// The fixture's HTTPS certificate is pinned before contacting the management
// API. Only the public root is downloaded, once, into the private workspace.
func (s *supervisor) pebble(cert []byte) ([]byte, error) {
	config := map[string]any{"pebble": map[string]any{
		"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"caaIdentities": []string{policy.CAAName},
		"certificate":   "pebble.pem", "privateKey": "pebble.key", "httpPort": 5002, "tlsPort": 5001,
		"keyAlgorithm": "ecdsa", "retryAfter": map[string]int{"authz": 1, "order": 1},
		"profiles": map[string]any{"classic": map[string]any{"description": "Synthetic lab", "validityPeriod": 31}},
	}}
	data, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	if err := store.Atomic(filepath.Join(s.dir, "pebble.json"), data); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(s.ctx, "pebble", "-config", "pebble.json", "-dnsserver", dnsAddress)
	// Do not inherit proxies, PEBBLE_VA_ALWAYS_VALID or ambient test options.
	cmd.Env = []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0", "PEBBLE_WFE_NONCEREJECT=0"}
	if err := s.start("pebble", cmd); err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cert) {
		return nil, identity.ErrCertificate
	}
	httpClient := acme.Transport(pool)
	defer httpClient.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://127.0.0.1:15000/roots/0", nil)
	if err != nil {
		return nil, err
	}
	for {
		resp, err := httpClient.Do(req)
		if err == nil {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || len(body) > 16384 {
				return nil, acme.ErrCA
			}
			if _, err := pinnedRoot(body); err != nil {
				return nil, err
			}
			return body, nil
		}
		select {
		case <-s.done:
			return nil, acme.ErrCA
		case <-ctx.Done():
			return nil, acme.ErrCA
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func pinnedRoot(data []byte) (*x509.CertPool, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, identity.ErrCertificate
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || cert.CheckSignatureFrom(cert) != nil {
		return nil, identity.ErrCertificate
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots, nil
}

func bindingID(key *ecdsa.PrivateKey, root, agentPin []byte) (string, error) {
	public, err := key.PublicKey.Bytes()
	if err != nil {
		return "", err
	}
	return identity.Fingerprint(public) + ":" + identity.Fingerprint(root) + ":" + identity.Fingerprint(agentPin), nil
}

func (s *supervisor) bootstrap(p policy.Profile) error {
	path := func(base string) string { return filepath.Join(s.dir, base) }
	profile, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := store.Atomic(path("profile.json"), profile); err != nil {
		return err
	}
	zone := dnsserver.Zone{Path: path("zone.json"), Profile: p}
	if err := zone.Init(); err != nil {
		return err
	}
	if err := s.worker("dns"); err != nil {
		return err
	}
	now := protocol.TrustedTime()
	if now.IsZero() {
		return errors.New("keine synchronisierte Systemzeit")
	}
	var transport, agentPin []byte
	for _, role := range []string{policy.AgentName, policy.IssuerName, "pebble"} {
		cert, key, err := identity.LabPair(role, now)
		if err != nil {
			return err
		}
		if err := store.Atomic(path(role+".pem"), cert); err != nil {
			return err
		}
		if err := store.Atomic(path(role+".key"), key); err != nil {
			return err
		}
		switch role {
		case "pebble":
			transport = cert
		case policy.AgentName:
			agentPin = cert
		}
	}
	root, err := s.pebble(transport)
	if err != nil {
		return err
	}
	if err := store.Atomic(path("root.pem"), root); err != nil {
		return err
	}
	account, err := identity.NewKey()
	if err != nil {
		return err
	}
	raw, err := account.Bytes()
	if err != nil {
		return err
	}
	if err := store.Atomic(path("account.key"), raw); err != nil {
		return err
	}
	id, err := bindingID(account, root, agentPin)
	if err != nil {
		return err
	}
	if err := store.Init(path("issuer"), issuer.Initial(p, id)); err != nil {
		return err
	}
	if err := store.Init(path("agent"), webhook.Initial(p)); err != nil {
		return err
	}
	if err := consumer.Init(path("consumer"), p); err != nil {
		return err
	}
	if err := s.worker("issuer"); err != nil {
		return err
	}
	s.socket, err = webhook.Listen(path(webhook.Socket))
	if err != nil {
		return err
	}
	return s.worker("agent")
}

// Run never attaches to an existing directory or reuses a previous CA.
// Pebble keeps its database and signing keys only for this process lifetime.
func Run(ctx context.Context, kind string) error {
	p, err := policy.Lab(kind, uint32(os.Geteuid()))
	if err != nil {
		return err
	}
	for _, tool := range []string{"pebble", map[string]string{"nginx": "nginx", "apache": "apache2", "sedat": "sedat"}[kind]} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s fehlt im PATH", tool)
		}
	}
	dir, err := os.MkdirTemp("/tmp", "secure-acme-lab-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	s := supervisor{dir: dir, ctx: ctx, done: make(chan exit, 4)}
	defer func() {
		cancel()
		s.wg.Wait()
		if s.socket != nil {
			s.socket.Close()
		}
		os.RemoveAll(dir)
	}()
	if err := s.bootstrap(p); err != nil {
		return err
	}
	// The directory is explicit operator output, not part of API diagnostics.
	fmt.Println(dir)
	restarted := make(map[string]bool)
	for {
		select {
		case <-ctx.Done():
			return nil
		case stopped := <-s.done:
			if ctx.Err() != nil {
				return nil
			}
			role := stopped.role
			// A signaled worker may reopen its existing snapshot once.
			// Never recreate the CA, retry a state error or re-run bootstrap.
			if role == "pebble" || !stopped.signaled || restarted[role] {
				return fmt.Errorf("%s: Laborprozess unerwartet beendet", role)
			}
			restarted[role] = true
			fmt.Fprintf(os.Stderr, "%s: einmaliger Wiederanlauf mit bestehendem Zustand\n", role)
			if err := s.worker(role); err != nil {
				return err
			}
		}
	}
}
