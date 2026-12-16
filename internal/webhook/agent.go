// SPDX-License-Identifier: Apache-2.0

// Package webhook owns the local key. Neither protocol.Submission nor
// protocol.Result contains a field for forwarding that key.
package webhook

import (
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

type localOrder struct {
	Request             protocol.Request
	Reference, BodyHash string
	Key, CSR            []byte
	Result              protocol.Result
}

type Database struct {
	Profile policy.Profile
	Orders  map[string]localOrder
	Pending string
}

func Initial(p policy.Profile) Database {
	return Database{Profile: p, Orders: make(map[string]localOrder)}
}

func Open(dir string, p policy.Profile) (*store.Store[Database], error) {
	return store.Open(dir, func(db Database) bool {
		if !p.Valid() || db.Profile != p || db.Orders == nil || len(db.Orders) > 64 {
			return false
		}
		for id, o := range db.Orders {
			if id != o.Request.ID || !o.Request.Valid() || o.Request.Profile != p.ID ||
				!protocol.ValidID(o.Reference) || len(o.BodyHash) != 64 ||
				(o.Result != (protocol.Result{}) && !o.Result.Valid()) ||
				(o.Result.Reference != "" && o.Result.Reference != o.Reference) {
				return false
			}
			if id != db.Pending {
				switch o.Result.State {
				case "activated", "failed", "not_due":
					if len(o.Key)+len(o.CSR) != 0 {
						return false
					}
				default:
					return false
				}
			}
		}
		if db.Pending == "" {
			return true
		}
		o, ok := db.Orders[db.Pending]
		_, err := identity.VerifyCSR(o.CSR, p.DNSName())
		return ok && len(o.Key) > 0 && err == nil
	})
}

type Consumer interface {
	Activate(context.Context, []byte, []byte) (*x509.Certificate, error)
}

type Agent struct {
	Profile  policy.Profile
	Current  func() bool
	Now      func() time.Time
	DB       *store.Store[Database]
	Issuer   protocol.Issuer
	Consumer Consumer
	submit   sync.Mutex
}

func (a *Agent) renew(ctx context.Context, r protocol.Request, hash string) (protocol.Result, int) {
	a.submit.Lock()
	defer a.submit.Unlock()
	if !a.Current() || r.Profile != a.Profile.ID {
		return protocol.Result{Error: "DENIED"}, 403
	}
	now := a.Now()
	if now.IsZero() || ctx.Err() != nil {
		return protocol.Unavailable("")
	}
	if !r.Fresh(now) {
		return protocol.Result{Error: "STALE"}, 400
	}
	db, err := a.DB.Read()
	if err != nil {
		return protocol.Unavailable("")
	}
	o, ok := db.Orders[r.ID]
	if ok {
		if o.BodyHash != hash || o.Request != r {
			return protocol.Result{Error: "CONFLICT"}, 409
		}
		if o.Result.State == "not_due" {
			return o.Result, 200
		}
		if o.Result.State != "" {
			return o.Result, 202
		}
	} else {
		if db.Pending != "" || len(db.Orders) >= 64 {
			return protocol.Result{Error: "LIMIT"}, 429
		}
		key, csr, err := identity.NewRequest(a.Profile.DNSName())
		if err != nil {
			return protocol.Unavailable("")
		}
		o = localOrder{Request: r, Reference: protocol.NewID(), BodyHash: hash, Key: key, CSR: csr}
		if err := a.DB.Update(func(state *Database) error {
			state.Orders[r.ID], state.Pending = o, r.ID
			return nil
		}); err != nil {
			return protocol.Unavailable("")
		}
	}
	if !a.Current() || !r.Fresh(a.Now()) || ctx.Err() != nil {
		return protocol.Unavailable(o.Reference)
	}
	out, code := a.Issuer.Submit(ctx, protocol.Submission{
		Request: r, Caller: a.Profile.UID, Epoch: a.Profile.Epoch, Reference: o.Reference, CSR: o.CSR,
	})
	if !out.Valid() || code == 503 || (code == 202 && out.Reference != o.Reference) || (code == 200 && out.State != "not_due") {
		return protocol.Unavailable(o.Reference)
	}
	err = a.DB.Update(func(state *Database) error {
		if state.Pending != r.ID || state.Orders[r.ID].Result.State == "activation_failed" {
			return nil
		}
		switch code {
		case 202:
			o.Result = out
			state.Orders[r.ID] = o
		case 200:
			o.Key, o.CSR, o.Result = nil, nil, out
			state.Orders[r.ID], state.Pending = o, ""
		default:
			delete(state.Orders, r.ID)
			state.Pending = ""
		}
		return nil
	})
	if err != nil {
		return protocol.Unavailable(o.Reference)
	}
	return out, code
}

func (a *Agent) status(ctx context.Context, id string) (protocol.Result, int) {
	db, err := a.DB.Read()
	if err != nil {
		return protocol.Unavailable("")
	}
	o, ok := db.Orders[id]
	if !ok || !a.Current() || o.Request.Profile != a.Profile.ID {
		return protocol.Result{Error: "NOT_FOUND"}, 404
	}
	if o.Result.State == "not_due" || o.Result.State == "activation_failed" {
		return o.Result, 200
	}
	got, code := a.Issuer.Lookup(ctx, id)
	if code != 200 || got.Result.Reference != o.Reference {
		return protocol.Unavailable(o.Reference)
	}
	return got.Result, 200
}

// Sync is the sole activation worker. A GET never installs a certificate.
// An ambiguous submission can be reconciled by ID without sending it again.
func (a *Agent) Sync(ctx context.Context) error {
	db, err := a.DB.Read()
	if err != nil || db.Pending == "" {
		return err
	}
	id := db.Pending
	o := db.Orders[id]
	// Failed validation or rollback requires the operator's attention.
	// Do not loop on a failing consumer, and do not release another order.
	if o.Result.State == "activation_failed" {
		return nil
	}
	if !a.Current() || a.Now().IsZero() {
		return policy.ErrPolicy
	}
	got, code := a.Issuer.Lookup(ctx, id)
	if code != 200 || got.Result.Reference != o.Reference {
		return nil
	}
	switch got.Result.State {
	case "finalized":
		if !a.Current() || a.Now().IsZero() {
			return policy.ErrPolicy
		}
		leaf, err := a.Consumer.Activate(ctx, o.Key, got.Chain)
		if err != nil {
			got.Result.State = "activation_failed"
			got.Result.Error = "ACTIVATION_FAILED"
		} else {
			if !a.Current() || a.Now().IsZero() {
				return policy.ErrPolicy
			}
			got.Result, code = a.Issuer.Activate(ctx, protocol.Receipt{
				ID: id, Reference: o.Reference, Digest: identity.Fingerprint(leaf.Raw),
			})
			if code != 200 || got.Result.Reference != o.Reference || got.Result.State != "activated" {
				return nil
			}
		}
	case "activated", "failed":
	default:
		return nil
	}
	return a.DB.Update(func(state *Database) error {
		if state.Pending != id {
			return store.ErrState
		}
		o.Result = got.Result
		if o.Result.State != "activation_failed" {
			o.Key, o.CSR = nil, nil
			state.Pending = ""
		}
		state.Orders[id] = o
		return nil
	})
}

func (a *Agent) Run(ctx context.Context) error {
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if err := a.Sync(ctx); err != nil && !errors.Is(err, policy.ErrPolicy) {
				return err
			}
		}
	}
}
