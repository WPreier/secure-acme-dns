// SPDX-License-Identifier: Apache-2.0

package acmeclient

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/config"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"github.com/miekg/dns"
)

func TestChallengeRecordName(t *testing.T) {
	cases := map[string]string{
		"app1.brz.co.at":     "_acme-challenge.app1.brz.co.at.",
		"*.app1.brz.co.at":   "_acme-challenge.app1.brz.co.at.",
		"APP1.BRZ.CO.AT.":    "_acme-challenge.app1.brz.co.at.",
	}
	for in, want := range cases {
		if got := ChallengeRecordName(in); got != want {
			t.Errorf("ChallengeRecordName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNeedsRenewal(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// No cert yet -> must renew
	if !NeedsRenewal(store.DomainRecord{}, now, 30) {
		t.Fatal("expected renewal when NotAfter is zero")
	}

	// 90-day cert with 45 days remaining -> not due
	rec90 := store.DomainRecord{
		NotBefore: now.Add(-45 * 24 * time.Hour),
		NotAfter:  now.Add(45 * 24 * time.Hour),
	}
	if NeedsRenewal(rec90, now, 30) {
		t.Fatal("expected 90d cert with 45d left not to need renewal")
	}

	// 90-day cert with 29 days remaining -> due
	rec90Due := store.DomainRecord{
		NotBefore: now.Add(-61 * 24 * time.Hour),
		NotAfter:  now.Add(29 * 24 * time.Hour),
	}
	if !NeedsRenewal(rec90Due, now, 30) {
		t.Fatal("expected 90d cert with 29d left to need renewal")
	}

	// Short 6-day cert with 3 days remaining (L/3 = 2d) -> not due yet
	recShort := store.DomainRecord{
		NotBefore: now.Add(-3 * 24 * time.Hour),
		NotAfter:  now.Add(3 * 24 * time.Hour),
	}
	if NeedsRenewal(recShort, now, 30) {
		t.Fatal("expected 6d cert with 3d left not to renew before L/3")
	}

	// Short 6-day cert with 1 day remaining -> due
	recShortDue := store.DomainRecord{
		NotBefore: now.Add(-5 * 24 * time.Hour),
		NotAfter:  now.Add(1 * 24 * time.Hour),
	}
	if !NeedsRenewal(recShortDue, now, 30) {
		t.Fatal("expected 6d cert with 1d left to need renewal")
	}
}

func TestCheckCNAMEVerifiesAllSANs(t *testing.T) {
	// Local mock DNS server returning a valid CNAME for primary, wrong CNAME for SAN.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	var recordsMu sync.Mutex
	records := map[string]string{
		"_acme-challenge.ppc.at.":     "kh.acme.brz.co.at.",
		"_acme-challenge.www.ppc.at.": "ppc-at.acme.brz.co.at.",
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 {
			q := strings.ToLower(r.Question[0].Name)
			recordsMu.Lock()
			target, ok := records[q]
			recordsMu.Unlock()
			if ok {
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: target,
				})
			}
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	rec, err := st.Add(store.DomainRecord{
		Domain:    "ppc.at",
		SANs:      []string{"www.ppc.at"},
		Subdomain: "kh",
	})
	if err != nil {
		t.Fatalf("add domain: %v", err)
	}

	cfg := config.Default()
	cfg.PropagationResolver = pc.LocalAddr().String()
	mgr := NewManager(cfg, st, nil, nil)

	// 1. SAN mismatch must fail CheckCNAME.
	res, err := mgr.CheckCNAME(context.Background(), rec.ID)
	if err != nil {
		t.Fatalf("CheckCNAME: %v", err)
	}
	if res.OK {
		t.Fatalf("expected CheckCNAME to fail on SAN mismatch, got OK: %+v", res)
	}
	if !strings.Contains(res.Message, "_acme-challenge.www.ppc.at.") {
		t.Fatalf("expected message to mention failing SAN, got %q", res.Message)
	}

	if want := "_acme-challenge.www.ppc.at.: points to ppc-at.acme.brz.co.at. instead of kh.acme.brz.co.at."; !strings.Contains(res.MessageEN, want) {
		t.Fatalf("English message = %q, want %q", res.MessageEN, want)
	}

	// 2. Fixing the SAN makes CheckCNAME pass.
	recordsMu.Lock()
	records["_acme-challenge.www.ppc.at."] = "kh.acme.brz.co.at."
	recordsMu.Unlock()
	res, err = mgr.CheckCNAME(context.Background(), rec.ID)
	if err != nil {
		t.Fatalf("CheckCNAME after fix: %v", err)
	}
	if !res.OK || len(res.Checks) != 2 {
		t.Fatalf("expected CheckCNAME OK with 2 checks, got %+v", res)
	}
}
