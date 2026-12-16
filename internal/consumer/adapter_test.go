// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
)

type pair struct{ key, chain []byte }

func testPairs(t *testing.T, name string, now time.Time) (*x509.CertPool, pair, pair) {
	t.Helper()
	ca, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), Subject: pkix.Name{CommonName: "fixture"}}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	makePair := func(ttl time.Duration) pair {
		key, err := identity.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ttl)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, ca)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM, err := identity.KeyPEM(key)
		if err != nil {
			t.Fatal(err)
		}
		return pair{keyPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	}
	return roots, makePair(time.Hour), makePair(3 * time.Hour)
}

// Refuse the second live probe, then require an actual third reload/probe
// of the previous generation. The integration test wraps a real process.
type rejectSecond struct {
	driver
	calls              int
	closed, alwaysFail bool
}

func (d *rejectSecond) apply(ctx context.Context, c tls.Certificate) error {
	d.calls++
	if d.driver != nil {
		if err := d.driver.apply(ctx, c); err != nil {
			return err
		}
	}
	if d.calls == 2 || d.alwaysFail {
		return ErrActivation
	}
	return nil
}
func (d *rejectSecond) healthy(ctx context.Context, c tls.Certificate) bool {
	return d.driver == nil || d.driver.healthy(ctx, c)
}
func (d *rejectSecond) close() {
	d.closed = true
	if d.driver != nil {
		d.driver.close()
	}
}

func exerciseRollback(t *testing.T, kind string, real bool) {
	t.Helper()
	p, err := policy.Lab(kind, max(1, uint32(os.Geteuid())))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	roots, first, second := testPairs(t, p.DNSName(), now)
	dir := filepath.Join(t.TempDir(), "consumer")
	if err := Init(dir, p); err != nil {
		t.Fatal(err)
	}
	a := &Adapter{dir: dir, p: p, roots: roots, now: func() time.Time { return now }, current: func() bool { return true }}
	if real {
		a, err = Open(t.Context(), dir, p, roots, a.now, a.current)
		if err != nil {
			t.Fatal(err)
		}
	}
	d := &rejectSecond{driver: a.process}
	a.process = d
	defer a.Close()
	if _, err := a.Activate(t.Context(), first.key, first.chain); err != nil {
		t.Fatalf("first activation: %v", err)
	}
	if _, err := a.Activate(t.Context(), first.key, first.chain); err != nil || d.calls != 1 {
		t.Fatal("redelivery not idempotent")
	}
	if _, err := a.Activate(t.Context(), first.key, second.chain); err == nil || d.calls != 1 {
		t.Fatal("mismatched key")
	}
	if _, err := a.Activate(t.Context(), first.key, append(first.chain, second.chain...)); err == nil || d.calls != 1 {
		t.Fatal("extraneous certificate")
	}
	files := []string{filepath.Join(dir, "live", keyFile), filepath.Join(dir, "live", chainFile)}
	before := make([]os.FileInfo, 2)
	for i, path := range files {
		before[i], err = os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Activate(t.Context(), second.key, second.chain); !errors.Is(err, ErrActivation) || d.calls != 3 || d.closed {
		t.Fatal("failed activation not rolled back and probed")
	}
	for i, path := range files {
		got, err := os.ReadFile(path)
		fi, statErr := os.Stat(path)
		if err != nil || statErr != nil || !bytes.Equal(got, [][]byte{first.key, first.chain}[i]) || !os.SameFile(fi, before[i]) {
			t.Fatal("failed to restore original pair")
		}
	}
	now = now.Add(2 * time.Hour)
	if _, err := a.Activate(t.Context(), first.key, first.chain); err == nil {
		t.Fatal("expired certificate accepted")
	}
	if _, err := a.Activate(t.Context(), second.key, second.chain); err != nil {
		t.Fatalf("expired generation blocked renewal: %v", err)
	}
	for i, path := range files {
		fi, err := os.Stat(path)
		if err != nil || os.SameFile(fi, before[i]) != (kind == "sedat") {
			t.Fatal("incorrect inode change")
		}
	}
	if real {
		// Recreate a crash between changing the live pair and committing
		// the marker. Reopen must repair the pair before serving anything.
		a.Close()
		if kind == "sedat" {
			if err := os.WriteFile(files[0], []byte("interrupted"), 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			link := filepath.Join(dir, "unverified")
			if err := os.Symlink("not-committed", link); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(link, filepath.Join(dir, "live")); err != nil {
				t.Fatal(err)
			}
		}
		recovered, err := Open(t.Context(), dir, p, roots, a.now, a.current)
		if err != nil {
			t.Fatalf("reopen after interrupted activation: %v", err)
		}
		defer recovered.Close()
		for i, path := range files {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, [][]byte{second.key, second.chain}[i]) {
				t.Fatal("unverified pair after restart")
			}
		}
		return
	}
	d.alwaysFail = true
	now = now.Add(-2 * time.Hour)
	if _, err := a.Activate(t.Context(), first.key, first.chain); !errors.Is(err, ErrRollback) || !d.closed {
		t.Fatal("failed rollback did not stop fixture")
	}
	// A missing live file must not be recreated behind the sandbox.
	if kind == "sedat" {
		if err := os.Remove(files[0]); err != nil {
			t.Fatal(err)
		}
		g := &generation{key: second.key, chain: second.chain}
		if writeInPlace(filepath.Join(dir, "live"), g) == nil {
			t.Fatal("missing inode accepted")
		}
	}
}

func TestRollback(t *testing.T) {
	for _, kind := range []string{"nginx", "apache", "sedat"} {
		t.Run(kind, func(t *testing.T) { exerciseRollback(t, kind, false) })
	}
}
