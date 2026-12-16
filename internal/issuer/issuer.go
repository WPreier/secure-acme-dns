// SPDX-License-Identifier: Apache-2.0

// Package issuer is the sole order and TXT writer for one lab profile.
package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

const maxOrders = 32

type Order struct {
	Submission protocol.Submission
	CSRDigest  string
	State      string
	Changed    time.Time
	URL        string
	TXT        string
	Chain      []byte
}

func (o Order) result() protocol.Result {
	return protocol.Result{State: o.State, Reference: o.Submission.Reference, Updated: o.Changed.UTC().Format(time.RFC3339Nano)}
}

func (o Order) active() bool { return o.State != "activated" && o.State != "failed" }

// Account binds the local test CA, account key and authorized agent pin.
type Database struct {
	Profile policy.Profile
	Account string
	Orders  map[string]Order
	NextDue time.Time
}

func Initial(p policy.Profile, account string) Database {
	return Database{Profile: p, Account: account, Orders: make(map[string]Order)}
}

func Open(dir string, p policy.Profile, account string) (*store.Store[Database], error) {
	return store.Open(dir, func(db Database) bool {
		if !p.Valid() || db.Profile != p || account == "" || db.Account != account ||
			db.Orders == nil || len(db.Orders) > maxOrders {
			return false
		}
		active := 0
		for id, order := range db.Orders {
			sub := order.Submission
			if !sub.Request.Valid() || id != sub.Request.ID || !authorized(p, sub) || order.CSRDigest != identity.Fingerprint(sub.CSR) ||
				!protocol.ValidID(sub.Reference) || order.Changed.IsZero() || len(sub.CSR) == 0 {
				return false
			}
			switch order.State {
			case "accepted", "order_pending", "outcome_unknown", "failed":
			case "ordered", "publishing", "txt_published", "dns_verified", "confirming", "finalizing", "cleanup_pending":
				if order.URL == "" {
					return false
				}
			case "activated", "finalized":
				if len(order.Chain) == 0 || order.URL == "" {
					return false
				}
			default:
				return false
			}
			if order.active() {
				active++
			}
		}
		return active <= 1
	})
}

type Service struct {
	Profile policy.Profile
	Current func() bool
	Now     func() time.Time
	DB      *store.Store[Database]
	Roots   *x509.CertPool
}

func authorized(p policy.Profile, sub protocol.Submission) bool {
	return sub.Caller == p.UID && sub.Request.Profile == p.ID && sub.Epoch == p.Epoch
}

func (s *Service) Submit(_ context.Context, sub protocol.Submission) (protocol.Result, int) {
	p, r := s.Profile, sub.Request
	if !p.Valid() || !s.Current() || !authorized(p, sub) {
		return protocol.Result{Error: "DENIED"}, 403
	}
	now := s.Now()
	if now.IsZero() {
		return protocol.Unavailable(sub.Reference)
	}
	if !r.Valid() || !r.Fresh(now) || !protocol.ValidID(sub.Reference) {
		return protocol.Result{Error: "INVALID_REQUEST"}, 400
	}
	if _, err := identity.VerifyCSR(sub.CSR, p.DNSName()); err != nil {
		return protocol.Result{Error: "DENIED"}, 403
	}
	var out protocol.Result
	code := 202
	err := s.DB.Update(func(db *Database) error {
		if prev, ok := db.Orders[r.ID]; ok {
			old := prev.Submission
			if old.Request != r || old.Reference != sub.Reference || !bytes.Equal(old.CSR, sub.CSR) {
				out, code = protocol.Result{Error: "CONFLICT"}, 409
			} else {
				out = prev.result()
			}
			return nil
		}
		if now.Before(db.NextDue) {
			out, code = protocol.Result{State: "not_due"}, 200
			return nil
		}
		if len(db.Orders) >= maxOrders {
			out, code = protocol.Result{Error: "LIMIT"}, 429
			return nil
		}
		for _, other := range db.Orders {
			if other.active() {
				out, code = protocol.Result{Error: "LIMIT"}, 429
				return nil
			}
			if other.Submission.Reference == sub.Reference {
				out, code = protocol.Result{Error: "CONFLICT"}, 409
				return nil
			}
		}
		o := Order{Submission: sub, CSRDigest: identity.Fingerprint(sub.CSR), State: "accepted", Changed: now}
		db.Orders[r.ID] = o
		out = o.result()
		return nil
	})
	if err != nil {
		return protocol.Unavailable(sub.Reference)
	}
	return out, code
}

func (s *Service) Lookup(_ context.Context, id string) (protocol.Delivery, int) {
	db, err := s.DB.Read()
	if err != nil {
		return protocol.Delivery{Result: protocol.Result{Error: "UNAVAILABLE"}}, 503
	}
	o, ok := db.Orders[id]
	if !ok || !s.Current() || !authorized(s.Profile, o.Submission) {
		return protocol.Delivery{Result: protocol.Result{Error: "NOT_FOUND"}}, 404
	}
	out := protocol.Delivery{Result: o.result()}
	if o.State == "finalized" {
		if s.Now().IsZero() {
			return protocol.Delivery{Result: protocol.Result{Error: "UNAVAILABLE"}}, 503
		}
		out.Chain = o.Chain
	}
	return out, 200
}

func (s *Service) leaf(o Order, now time.Time) (*x509.Certificate, error) {
	pub, err := identity.VerifyCSR(o.Submission.CSR, s.Profile.DNSName())
	if err != nil {
		return nil, err
	}
	return identity.VerifyChain(o.Chain, s.Roots, pub, s.Profile.DNSName(), now)
}

func (s *Service) Activate(_ context.Context, ack protocol.Receipt) (protocol.Result, int) {
	now := s.Now()
	if !s.Current() || now.IsZero() {
		return protocol.Unavailable("")
	}
	out, code := protocol.Result{Error: "DENIED"}, 403
	err := s.DB.Update(func(db *Database) error {
		o, ok := db.Orders[ack.ID]
		if !ok || !authorized(s.Profile, o.Submission) || ack.Reference != o.Submission.Reference ||
			(o.State != "finalized" && o.State != "activated") {
			return nil
		}
		leaf, err := s.leaf(o, now)
		if err != nil || identity.Fingerprint(leaf.Raw) != ack.Digest {
			return nil
		}
		if o.State == "finalized" {
			o.State, o.Changed = "activated", now
			db.NextDue = identity.Due(leaf)
			db.Orders[ack.ID] = o
		}
		out, code = o.result(), 200
		return nil
	})
	if err != nil {
		return protocol.Unavailable("")
	}
	return out, code
}
