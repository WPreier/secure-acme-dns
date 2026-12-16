// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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

var workspace = regexp.MustCompile(`^/tmp/secure-acme-lab-[0-9]+$`)

func serve(ctx context.Context, s *http.Server, l net.Listener, run func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- s.Serve(l) }()
	go func() { done <- run(ctx) }()
	os.Stdout.WriteString("1")
	err := <-done
	cancel()
	drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if s.Shutdown(drain) != nil {
		s.Close()
	}
	<-done
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Worker is called only in the private workspace. Each child reads only its
// own key and pins. All three roles share a UID in this unprivileged fixture;
// process separation alone does not provide a production access boundary.
func Worker(ctx context.Context, role string, info http.Handler) error {
	dir, err := os.Getwd()
	if err != nil || !workspace.MatchString(dir) || !store.PrivateDir(dir) {
		return policy.ErrPolicy
	}
	p, err := policy.Load("profile.json")
	if err != nil || p.UID != uint32(os.Geteuid()) {
		return policy.ErrPolicy
	}
	zone := dnsserver.Zone{Path: "zone.json", Profile: p}
	if role == "dns" {
		dns, err := dnsserver.Listen(dnsPort, zone)
		if err != nil {
			return err
		}
		os.Stdout.WriteString("1")
		return dns.Serve(ctx)
	}
	local, peer := policy.AgentName, policy.IssuerName
	if role == "issuer" {
		local, peer = peer, local
	} else if role != "agent" {
		return policy.ErrPolicy
	}
	certPEM, err := os.ReadFile(local + ".pem")
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(local + ".key")
	if err != nil {
		return err
	}
	key, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if key.Leaf == nil || key.Leaf.VerifyHostname(local) != nil {
		return policy.ErrPolicy
	}
	pin, err := os.ReadFile(peer + ".pem")
	if err != nil {
		return err
	}
	mtls, err := identity.MutualTLS(key, pin, role == "issuer")
	if err != nil {
		return err
	}
	root, err := os.ReadFile("root.pem")
	if err != nil {
		return err
	}
	roots, err := pinnedRoot(root)
	if err != nil {
		return err
	}
	current := func() bool {
		got, err := policy.Load("profile.json")
		localCert, localErr := os.ReadFile(local + ".pem")
		currentPin, pinErr := os.ReadFile(peer + ".pem")
		currentRoot, rootErr := os.ReadFile("root.pem")
		now := time.Now()
		return err == nil && got == p && !now.Before(key.Leaf.NotBefore) && now.Before(key.Leaf.NotAfter) &&
			localErr == nil && bytes.Equal(localCert, certPEM) && pinErr == nil && bytes.Equal(currentPin, pin) &&
			rootErr == nil && bytes.Equal(currentRoot, root)
	}
	if role == "agent" {
		f := os.NewFile(3, "webhook")
		if f == nil {
			return policy.ErrPolicy
		}
		socket, err := webhook.Adopt(filepath.Join(dir, webhook.Socket), f)
		f.Close()
		if err != nil {
			return err
		}
		defer socket.Close()
		db, err := webhook.Open("agent", p)
		if err != nil {
			return err
		}
		defer db.Close()
		adapter, err := consumer.Open(ctx, filepath.Join(dir, "consumer"), p, roots, protocol.TrustedTime, current)
		if err != nil {
			return err
		}
		defer adapter.Close()
		agent := webhook.Agent{Profile: p, Current: current, Now: protocol.TrustedTime, DB: db,
			Issuer: protocol.NewRemote(mtls), Consumer: adapter}
		return serve(ctx, agent.Server(info), socket, agent.Run)
	}
	raw, err := os.ReadFile("account.key")
	if err != nil {
		return err
	}
	account, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), raw)
	if err != nil {
		return err
	}
	id, err := bindingID(account, root, pin)
	if err != nil {
		return err
	}
	db, err := issuer.Open("issuer", p, id)
	if err != nil {
		return err
	}
	defer db.Close()
	cert, err := os.ReadFile("pebble.pem")
	transportRoots := x509.NewCertPool()
	if err != nil || !transportRoots.AppendCertsFromPEM(cert) || !current() || protocol.TrustedTime().IsZero() {
		return policy.ErrPolicy
	}
	ca, err := acme.New(ctx, p, account, transportRoots)
	if err != nil {
		return err
	}
	service := &issuer.Service{Profile: p, Current: current, Now: protocol.TrustedTime, DB: db, Roots: roots}
	worker := issuer.Worker{Service: service, CA: ca, DNS: zone, Resolver: dnsAddress}
	l, err := tls.Listen("tcp4", protocol.IssuerAddr, mtls)
	if err != nil {
		return err
	}
	return serve(ctx, protocol.Server(protocol.PrivateHandler(service)), l, worker.Run)
}
