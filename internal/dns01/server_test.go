// SPDX-License-Identifier: Apache-2.0

package dns01

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

type fakeResponseWriter struct {
	msg *dns.Msg
}

func (f *fakeResponseWriter) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (f *fakeResponseWriter) RemoteAddr() net.Addr      { return &net.UDPAddr{} }
func (f *fakeResponseWriter) WriteMsg(m *dns.Msg) error { f.msg = m; return nil }
func (f *fakeResponseWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (f *fakeResponseWriter) Close() error        { return nil }
func (f *fakeResponseWriter) TsigStatus() error   { return nil }
func (f *fakeResponseWriter) TsigTimersOnly(bool) {}
func (f *fakeResponseWriter) Hijack()             {}

func query(srv *Server, name string, qtype uint16) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(name, qtype)
	w := &fakeResponseWriter{}
	srv.ServeDNS(w, req)
	return w.msg
}

func TestDNS01ServerResponses(t *testing.T) {
	srv := NewServer("acme.brz.co.at.", "acme-dns.brz.co.at.", "185.44.54.102", "hostmaster.brz.co.at.")

	// 1. SOA at apex
	resp := query(srv, "acme.brz.co.at.", dns.TypeSOA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || !resp.Authoritative || resp.RecursionAvailable {
		t.Fatalf("unexpected SOA response: rcode=%d answers=%d auth=%v ra=%v",
			resp.Rcode, len(resp.Answer), resp.Authoritative, resp.RecursionAvailable)
	}

	// 2. NS at apex
	resp = query(srv, "acme.brz.co.at.", dns.TypeNS)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("unexpected NS response: %+v", resp)
	}

	// 3. Unknown label -> NXDOMAIN with SOA
	resp = query(srv, "missing.acme.brz.co.at.", dns.TypeTXT)
	if resp.Rcode != dns.RcodeNameError || len(resp.Ns) != 1 {
		t.Fatalf("expected NXDOMAIN with SOA, got rcode=%d ns=%d", resp.Rcode, len(resp.Ns))
	}

	// 4. Outside zone -> REFUSED
	resp = query(srv, "example.com.", dns.TypeTXT)
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED outside zone, got rcode=%d", resp.Rcode)
	}

	// 5. Concurrent TXT values + 0x20 mixed-case query + selective removal
	if err := srv.AddTXT("app1.acme.brz.co.at.", "token-apex"); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddTXT("app1.acme.brz.co.at.", "token-wild"); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddTXT("outside.example.com.", "nope"); err == nil {
		t.Fatal("expected error when adding TXT outside zone")
	}

	// Mixed case query (0x20 randomization)
	resp = query(srv, "ApP1.AcMe.BrZ.cO.aT.", dns.TypeTXT)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 2 {
		t.Fatalf("expected 2 TXT answers, got rcode=%d len=%d", resp.Rcode, len(resp.Answer))
	}
	if resp.Answer[0].Header().Name != "ApP1.AcMe.BrZ.cO.aT." {
		t.Fatalf("expected 0x20 case preservation, got %q", resp.Answer[0].Header().Name)
	}

	// NODATA for existing label with A query
	resp = query(srv, "app1.acme.brz.co.at.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || len(resp.Ns) != 1 {
		t.Fatalf("expected NODATA with SOA, got rcode=%d ans=%d ns=%d", resp.Rcode, len(resp.Answer), len(resp.Ns))
	}

	// Selective removal leaves second TXT intact
	srv.RemoveTXT("app1.acme.brz.co.at.", "token-apex")
	vals := srv.LookupTXT("app1.acme.brz.co.at.")
	if len(vals) != 1 || vals[0] != "token-wild" {
		t.Fatalf("expected only token-wild remaining, got %v", vals)
	}
	srv.RemoveTXT("app1.acme.brz.co.at.", "token-wild")
	if got := srv.LookupTXT("app1.acme.brz.co.at."); len(got) != 0 {
		t.Fatalf("expected empty TXT after removal, got %v", got)
	}
}
