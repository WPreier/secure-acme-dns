// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

type delivery struct {
	testIssuer
	state    string
	receipts int
}

func (d *delivery) Lookup(context.Context, string) (protocol.Delivery, int) {
	return protocol.Delivery{Result: protocol.Result{State: d.state, Reference: d.sub.Reference, Updated: d.sub.Request.At},
		Chain: []byte("verified-by-test-adapter")}, 200
}
func (d *delivery) Activate(_ context.Context, ack protocol.Receipt) (protocol.Result, int) {
	if ack.ID != d.sub.Request.ID || ack.Reference != d.sub.Reference || ack.Digest != identity.Fingerprint([]byte("leaf")) {
		return protocol.Result{Error: "DENIED"}, 403
	}
	d.receipts++
	d.state = "activated"
	return protocol.Unavailable("") // receipt persisted, HTTP response lost
}

type adapter struct {
	calls int
	fail  bool
}

func (a *adapter) Activate(_ context.Context, key, chain []byte) (*x509.Certificate, error) {
	a.calls++
	if a.fail || len(key) == 0 || string(chain) != "verified-by-test-adapter" {
		return nil, errors.New("fixture rejected activation")
	}
	return &x509.Certificate{Raw: []byte("leaf")}, nil
}

func TestHostRecoveryAndLostReceipt(t *testing.T) {
	for _, scenario := range []string{"lost_receipt", "failed_activation"} {
		t.Run(scenario, func(t *testing.T) {
			p, _ := policy.Lab("nginx", 1000)
			dir := filepath.Join(t.TempDir(), "agent")
			if err := store.Init(dir, Initial(p)); err != nil {
				t.Fatal(err)
			}
			peer := &delivery{state: "finalized"}
			tls := &adapter{fail: scenario == "failed_activation"}
			a := Agent{Profile: p, Now: time.Now, Current: func() bool { return true }, Issuer: peer, Consumer: tls}
			reopen := func() {
				if a.DB != nil {
					a.DB.Close()
				}
				db, err := Open(dir, p)
				if err != nil {
					t.Fatal(err)
				}
				a.DB = db
			}
			reopen()
			defer func() { a.DB.Close() }()
			req := protocol.Request{ID: protocol.NewID(), Version: 1, Profile: p.ID, At: time.Now().UTC().Format(time.RFC3339Nano)}
			hash := identity.Fingerprint([]byte("fixture"))
			peer.down = true
			original, code := a.renew(t.Context(), req, hash)
			if code != 503 || original.Reference == "" {
				t.Fatal("unconfirmed request acknowledged")
			}
			reopen()
			peer.down = false
			out, code := a.renew(t.Context(), req, hash)
			if code != 202 || out.Reference != original.Reference {
				t.Fatal("changed reference after restart")
			}
			reopen()
			if _, code := a.status(t.Context(), req.ID); code != 200 || tls.calls != 0 {
				t.Fatal("GET triggered activation")
			}
			if err := a.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			reopen()
			if err := a.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			status, code := a.status(t.Context(), req.ID)
			db, err := a.DB.Read()
			if code != 200 || err != nil || tls.calls != 1 {
				t.Fatal("activation repeated")
			}
			if tls.fail {
				if status.State != "activation_failed" || peer.receipts != 0 || db.Pending != req.ID {
					t.Fatal("failure not latched")
				}
			} else if status.State != "activated" || peer.receipts != 1 || db.Pending != "" || len(db.Orders[req.ID].Key) != 0 {
				t.Fatal("receipt reconciliation failed")
			}
		})
	}
}
