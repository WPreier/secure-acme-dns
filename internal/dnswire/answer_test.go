// SPDX-License-Identifier: Apache-2.0

package dnswire

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WPreier/secure-acme-dns/internal/policy"
)

func query(host string, typ uint16) []byte {
	b := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, name(host)...)
	b = wire.AppendUint16(b, typ)
	return wire.AppendUint16(b, 1)
}

func TestTrustADQuery(t *testing.T) {
	p, _ := policy.Lab("nginx", 1000)
	values := []string{strings.Repeat("A", 43)}
	q := query(p.Challenge(), txt)
	q[3] = 0x20 // AD, as sent by net.Resolver with "options trust-ad"
	for _, tcp := range []bool{false, true} {
		got := Answer(q, tcp, p, values, true)
		// Authoritative CNAME + TXT, RD echoed but neither RA nor AD set.
		if len(got) < 12 || got[2] != 0x85 || got[3] != 0 || got[7] != 2 {
			t.Fatalf("unexpected reply to trust-ad query (tcp=%t): %x", tcp, got)
		}
	}
	q[3] |= 0x40 // reserved Z bit is still invalid
	if Answer(q, false, p, values, true) != nil {
		t.Fatal("accepted reserved DNS flag")
	}
}

func TestAuthoritative(t *testing.T) {
	p, _ := policy.Lab("nginx", 1000)
	values := []string{strings.Repeat("A", 43)}
	for _, tc := range []struct {
		host                            string
		typ                             uint16
		code, answers, authority, extra byte
	}{
		{p.Name, txt, 0, 0, 1, 0},
		{p.Name, caa, 0, 1, 0, 0},
		{"notlab.test.", txt, 5, 0, 0, 0},
		{"absent.lab.test.", txt, 3, 0, 1, 0},
		{zone, soa, 0, 1, 0, 0},
		{zone, nsType, 0, 1, 0, 1},
		{ns, a, 0, 1, 0, 0},
		{p.Challenge(), txt, 0, 2, 0, 0},
		{p.Target, txt, 0, 1, 0, 0},
	} {
		resp := Answer(query(tc.host, tc.typ), false, p, values, true)
		if len(resp) < 12 || resp[3] != tc.code || resp[7] != tc.answers || resp[9] != tc.authority ||
			resp[11] != tc.extra || (resp[2]&4 != 0) != (tc.code != 5) {
			t.Errorf("unexpected DNS answer for %s %d: %x", tc.host, tc.typ, resp)
		}
	}
	if caaReply := Answer(CAAQuery(p), false, p, nil, true); !bytes.HasSuffix(caaReply, []byte("\x00\x05issuepebble.lab.test")) {
		t.Fatal("unexpected CAA issue identity")
	}
	q := query(p.Target, txt)
	if got := Answer(q, false, p, nil, false); got[3] != 2 {
		t.Fatal("no SERVFAIL for unreadable zone")
	}
	for len(values) < 9 {
		values = append(values, values[0])
	}
	if got := Answer(q, false, p, values, true); got[2]&2 == 0 || got[7] != 0 || len(got) > 512 {
		t.Fatal("untruncated partial RRset")
	}
	if got := Answer(q, true, p, values, true); got[7] != 9 || got[2]&2 != 0 {
		t.Fatal("TCP RRset")
	}
	q[11] = 1
	q = append(q, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	if got := Answer(q, false, p, values, true); got[7] != 9 || got[11] != 1 {
		t.Fatal("EDNS response")
	}
	for i := range q {
		if Answer(q[:i], false, p, nil, true) != nil {
			t.Fatal("partial query accepted")
		}
	}
}

func FuzzAnswer(f *testing.F) {
	p, _ := policy.Lab("nginx", 1000)
	f.Add(query(p.Challenge(), txt))
	f.Add(query(zone, soa))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		a := Answer(b, false, p, nil, true)
		if a != nil && (len(a) < 12 || len(a) > 1232 || a[3]&128 != 0 || a[2]&128 == 0) {
			t.Fatal("invalid flags or length")
		}
	})
}
