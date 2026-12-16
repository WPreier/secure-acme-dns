// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acme"
	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

type fixture struct {
	*Worker
	sub                                                protocol.Submission
	dir                                                string
	now                                                time.Time
	revoke, invisible, lost                            bool
	newOrders, confirms, finalizes, publishes, deletes int
	view                                               acme.View
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	p, _ := policy.Lab("nginx", 1000)
	now := time.Now().UTC()
	f := &fixture{dir: filepath.Join(t.TempDir(), "issuer"), now: now}
	f.Worker = &Worker{Service: &Service{
		Profile: p, Current: func() bool { return !f.revoke }, Now: func() time.Time { return f.now },
	}, CA: f, DNS: f}
	f.view = acme.View{Status: "pending", Expires: now.Add(time.Hour), Challenge: "challenge", TXT: "test"}
	_, csr, err := identity.NewRequest(p.DNSName())
	if err != nil {
		t.Fatal(err)
	}
	f.sub = protocol.Submission{Request: protocol.Request{Version: 1, Profile: p.ID, ID: protocol.NewID(),
		At: now.Format(time.RFC3339Nano)}, Reference: protocol.NewID(), CSR: csr, Caller: p.UID, Epoch: p.Epoch}
	if err := store.Init(f.dir, Initial(p, "account")); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	t.Cleanup(func() { f.DB.Close() })
	return f
}

func (f *fixture) restart(t *testing.T) {
	if f.DB != nil {
		f.DB.Close()
	}
	var err error
	f.DB, err = Open(f.dir, f.Profile, "account")
	if err != nil {
		t.Fatal(err)
	}
}
func (f *fixture) NewOrder(context.Context) (string, error) {
	f.newOrders++
	if f.lost {
		return "", acme.ErrCA
	}
	return "order", nil
}
func (f *fixture) Inspect(context.Context, string) (acme.View, error)  { return f.view, nil }
func (f *fixture) Confirm(context.Context, string) error               { f.confirms++; return nil }
func (f *fixture) Finalize(context.Context, string, []byte) error      { f.finalizes++; return nil }
func (f *fixture) Certificate(context.Context, string) ([]byte, error) { return []byte("invalid"), nil }
func (f *fixture) Set(_, _ string, present bool) error {
	if present {
		f.publishes++
	} else {
		f.deletes++
	}
	return nil
}
func (f *fixture) Check(context.Context, string, string) error {
	if f.invisible {
		return errors.New("not visible")
	}
	return nil
}
func (f *fixture) step(t *testing.T) {
	t.Helper()
	if _, err := f.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRepeatedOrderAndUncertainResult(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			res, code := f.Submit(t.Context(), f.sub)
			if code != 202 || res.Reference != f.sub.Reference {
				t.Error("not idempotent")
			}
		})
	}
	wg.Wait()
	f.restart(t)
	different := f.sub
	different.Request.At = f.now.Add(time.Second).Format(time.RFC3339Nano)
	if _, code := f.Submit(t.Context(), different); code != 409 {
		t.Fatal("changed request")
	}
	f.lost = true
	f.step(t)
	f.restart(t)
	f.step(t)
	got, code := f.Lookup(t.Context(), f.sub.Request.ID)
	if code != 200 || got.Result.State != "outcome_unknown" || f.newOrders != 1 || f.publishes != 0 {
		t.Fatal("unknown order retried")
	}
	different.Request.ID = protocol.NewID()
	if _, code := f.Submit(t.Context(), different); code != 429 {
		t.Fatal("new ID bypassed quota")
	}
}

func TestCrashBeforeOrderResponse(t *testing.T) {
	f := newFixture(t)
	f.Submit(t.Context(), f.sub)
	db, _ := f.DB.Read()
	o := db.Orders[f.sub.Request.ID]
	if err := f.save(&o, "order_pending"); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	f.step(t)
	got, _ := f.Lookup(t.Context(), f.sub.Request.ID)
	if got.Result.State != "outcome_unknown" || f.newOrders != 0 {
		t.Fatal("blind new order")
	}
}

func TestRestartDNSAndCleanup(t *testing.T) {
	f := newFixture(t)
	f.Submit(t.Context(), f.sub)
	f.step(t)
	f.restart(t)
	f.invisible = true
	if _, err := f.Step(t.Context()); err == nil || f.confirms != 0 || f.publishes != 1 {
		t.Fatal("premature confirmation")
	}
	f.restart(t)
	f.invisible = false
	f.step(t)
	f.restart(t)
	f.step(t)
	f.view.Status = "ready"
	f.step(t)
	f.restart(t)
	f.step(t)
	if f.confirms != 1 || f.finalizes != 1 || f.newOrders != 1 {
		t.Fatal("duplicate action")
	}
	f.view.Status = "valid"
	f.step(t)
	f.restart(t)
	f.step(t)
	got, _ := f.Lookup(t.Context(), f.sub.Request.ID)
	if got.Result.State != "failed" || len(got.Chain) != 0 || f.deletes != 1 {
		t.Fatal("invalid chain released or orphan TXT")
	}
}

func TestIndependentIssuerAuthorization(t *testing.T) {
	f := newFixture(t)
	for _, change := range []func(*protocol.Submission){
		func(s *protocol.Submission) { s.Caller++ },
		func(s *protocol.Submission) { s.Request.Profile = "web-apache" },
		func(s *protocol.Submission) { s.Epoch++ },
		func(s *protocol.Submission) { s.CSR = []byte("invalid") },
		func(s *protocol.Submission) { s.Request.At = f.now.Add(-91 * time.Second).Format(time.RFC3339Nano) },
	} {
		bad := f.sub
		change(&bad)
		if _, code := f.Submit(t.Context(), bad); code < 400 {
			t.Fatal("accepted invalid submission")
		}
		f.step(t)
	}
	if f.newOrders != 0 {
		t.Fatal("order placed")
	}
	f.Submit(t.Context(), f.sub)
	f.step(t)
	f.revoke = true
	if _, err := f.Step(t.Context()); err == nil || f.publishes != 0 {
		t.Fatal("policy not rechecked")
	}
	if _, code := f.Lookup(t.Context(), f.sub.Request.ID); code != 404 {
		t.Fatal("foreign order disclosed")
	}
}
