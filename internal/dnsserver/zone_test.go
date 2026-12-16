// SPDX-License-Identifier: Apache-2.0

package dnsserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
)

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestSimultaneousTXTAndVisibility(t *testing.T) {
	p, _ := policy.Lab("nginx", 1000)
	z := Zone{filepath.Join(t.TempDir(), "zone.json"), p}
	if err := z.Init(); err != nil {
		t.Fatal(err)
	}
	s, err := Listen(0, z)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	if z.CheckCAA(ctx, s.Addr()) != nil || z.CheckCAA(ctx, "resolver.invalid:8053") == nil {
		t.Fatal("CAA evidence")
	}
	other, _ := policy.Lab("apache", 1000)
	if (Zone{z.Path, other}).CheckCAA(ctx, s.Addr()) == nil {
		t.Fatal("CAA for wrong profile")
	}
	owner, second := protocol.NewID(), protocol.NewID()
	value := digest(owner)
	// Initial NODATA must never count as visibility. Publish after the
	// first lookup and force TCP fallback by exceeding the EDNS payload.
	ready := make(chan error, 1)
	go func() { ready <- z.Check(ctx, s.Addr(), value) }()
	select {
	case <-ready:
		t.Fatal("negative answer accepted")
	case <-time.After(100 * time.Millisecond):
	}
	for range 18 {
		id := protocol.NewID()
		if err := z.Set(id, digest(id), true); err != nil {
			t.Fatal(err)
		}
	}
	if z.Set(owner, value, true) != nil || z.Set(second, value, true) != nil {
		t.Fatal("publish")
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	if z.Set(owner, digest("different"), false) == nil || z.Set(owner, value, false) != nil || z.Set(owner, value, false) != nil {
		t.Fatal("ownership or idempotence")
	}
	values, err := z.values()
	if err != nil || !slices.Contains(values, value) || len(values) != 19 {
		t.Fatal("lost concurrent value")
	}
	if z.Set(second, value, false) != nil {
		t.Fatal("last release")
	}
	values, err = z.values()
	if err != nil || slices.Contains(values, value) || len(values) != 18 {
		t.Fatal("foreign TXT changed")
	}
	if err := os.WriteFile(z.Path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if z.Set(owner, value, true) == nil || z.CheckCAA(ctx, s.Addr()) == nil {
		t.Fatal("corruption ignored")
	}
}
