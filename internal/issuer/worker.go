// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/acme"
	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

type CA interface {
	NewOrder(context.Context) (string, error)
	Inspect(context.Context, string) (acme.View, error)
	Confirm(context.Context, string) error
	Finalize(context.Context, string, []byte) error
	Certificate(context.Context, string) ([]byte, error)
}

type DNS interface {
	CheckCAA(context.Context, string) error
	Set(ref, value string, present bool) error
	Check(context.Context, string, string) error
}

type Worker struct {
	*Service
	CA       CA
	DNS      DNS
	Resolver string
}

func (w *Worker) allowed(o Order) bool {
	if w.Now().IsZero() || !w.Current() || !authorized(w.Profile, o.Submission) {
		return false
	}
	_, err := identity.VerifyCSR(o.Submission.CSR, w.Profile.DNSName())
	return err == nil
}

func (w *Worker) save(o *Order, state string) error {
	id := o.Submission.Request.ID
	prev := o.State
	if state == "outcome_unknown" {
		log.Printf("outcome_unknown: Auftrag gesperrt; Labor prüfen (Referenz %s)", o.Submission.Reference)
	}
	o.State, o.Changed = state, w.Now()
	return w.DB.Update(func(db *Database) error {
		if db.Orders[id].State != prev || o.Changed.IsZero() {
			return store.ErrState
		}
		db.Orders[id] = *o
		return nil
	})
}

// Step runs on the sole writer goroutine. It never holds the database lock
// during network I/O. A restart may query an existing URL, but cannot repeat
// an unconfirmed newOrder, challenge submission or finalization.
func (w *Worker) Step(ctx context.Context) (time.Duration, error) {
	db, err := w.DB.Read()
	if err != nil {
		return 0, err
	}
	for _, o := range db.Orders {
		if !o.active() {
			continue
		}
		if !w.allowed(o) {
			return 0, store.ErrState
		}
		switch o.State {
		case "accepted":
			if err := w.DNS.CheckCAA(ctx, w.Resolver); err != nil {
				return 0, err
			}
			if err := w.save(&o, "order_pending"); err != nil {
				return 0, err
			}
			if !w.allowed(o) {
				return 0, store.ErrState
			}
			url, err := w.CA.NewOrder(ctx)
			if err != nil || url == "" {
				return 0, w.save(&o, "outcome_unknown")
			}
			o.URL = url
			return 0, w.save(&o, "ordered")
		case "order_pending":
			return 0, w.save(&o, "outcome_unknown")
		case "outcome_unknown", "finalized":
			return time.Second, nil
		case "cleanup_pending":
			if o.TXT != "" {
				if err := w.DNS.Set(o.Submission.Reference, o.TXT, false); err != nil {
					return 0, err
				}
			}
			if len(o.Chain) == 0 {
				return 0, w.save(&o, "failed")
			}
			return 0, w.save(&o, "finalized")
		default:
			return w.resume(ctx, o)
		}
	}
	return 200 * time.Millisecond, nil
}

func (w *Worker) resume(ctx context.Context, o Order) (time.Duration, error) {
	view, err := w.CA.Inspect(ctx, o.URL)
	if errors.Is(err, acme.ErrTerminal) {
		return 0, w.save(&o, "cleanup_pending")
	}
	if err != nil {
		return 0, err
	}
	if !w.allowed(o) || !w.Now().Before(view.Expires) {
		return 0, store.ErrState
	}
	switch view.Status {
	case "pending":
		if view.Challenge == "" || o.State == "confirming" {
			return view.Wait, nil
		}
		if o.State == "finalizing" || view.TXT == "" || (o.TXT != "" && o.TXT != view.TXT) {
			return 0, store.ErrState
		}
		// Reserve the full DNS evidence budget plus the CA polling delay.
		if !w.Now().Add(4*time.Second + view.Wait).Before(view.Expires) {
			return view.Wait, nil
		}
		o.TXT = view.TXT
		if err := w.save(&o, "publishing"); err != nil {
			return 0, err
		}
		if !w.allowed(o) {
			return 0, store.ErrState
		}
		if err := w.DNS.Set(o.Submission.Reference, o.TXT, true); err != nil {
			return 0, err
		}
		if err := w.save(&o, "txt_published"); err != nil {
			return 0, err
		}
		if err := w.DNS.Check(ctx, w.Resolver, o.TXT); err != nil {
			return 0, err
		}
		if err := w.save(&o, "dns_verified"); err != nil {
			return 0, err
		}
		if !w.allowed(o) || !w.Now().Before(view.Expires) {
			return 0, store.ErrState
		}
		if err := w.save(&o, "confirming"); err != nil {
			return 0, err
		}
		if !w.allowed(o) || !w.Now().Before(view.Expires) {
			return 0, store.ErrState
		}
		return view.Wait, w.CA.Confirm(ctx, view.Challenge)
	case "ready":
		if o.State == "finalizing" {
			return view.Wait, nil
		}
		if err := w.save(&o, "finalizing"); err != nil {
			return 0, err
		}
		if !w.allowed(o) || !w.Now().Before(view.Expires) {
			return 0, store.ErrState
		}
		return view.Wait, w.CA.Finalize(ctx, view.Finalize, o.Submission.CSR)
	case "processing":
		return view.Wait, nil
	case "valid":
		o.Chain, err = w.CA.Certificate(ctx, view.Certificate)
		if err != nil {
			return 0, err
		}
		if _, err = w.leaf(o, w.Now()); err != nil {
			o.Chain = nil
		}
		return 0, w.save(&o, "cleanup_pending")
	default:
		return 0, acme.ErrCA
	}
}

func (w *Worker) Run(ctx context.Context) error {
	for {
		wait, err := w.Step(ctx)
		if errors.Is(err, store.ErrState) {
			return err
		}
		if err != nil {
			wait = max(wait, 5*time.Second)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
