// SPDX-License-Identifier: Apache-2.0

package dns01

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Server is a lightweight authoritative DNS responder for ACME DNS-01 TXT challenges.
type Server struct {
	zone     string
	nsHost   string
	nsIP     net.IP
	soaEmail string

	mu     sync.RWMutex
	txt    map[string][]string
	serial uint32

	udpServer *dns.Server
	tcpServer *dns.Server
}

// NewServer creates a new authoritative DNS-01 server for the given delegated zone.
func NewServer(zone, nsHost, nsIP, soaEmail string) *Server {
	z := dns.Fqdn(strings.ToLower(zone))
	ns := dns.Fqdn(strings.ToLower(nsHost))
	em := dns.Fqdn(strings.ToLower(soaEmail))
	return &Server{
		zone:     z,
		nsHost:   ns,
		nsIP:     net.ParseIP(strings.TrimSpace(nsIP)),
		soaEmail: em,
		txt:      make(map[string][]string),
		serial:   uint32(time.Now().Unix()),
	}
}

// Zone returns the normalized delegated zone FQDN.
func (s *Server) Zone() string { return s.zone }

// AddTXT publishes a TXT record value for fqdn (must be inside the delegated zone).
// Multiple concurrent values per fqdn are supported (e.g. apex + wildcard).
func (s *Server) AddTXT(fqdn, value string) error {
	name := dns.Fqdn(strings.ToLower(fqdn))
	if !dns.IsSubDomain(s.zone, name) {
		return fmt.Errorf("name %q is outside zone %q", name, s.zone)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.txt[name] {
		if existing == value {
			return nil
		}
	}
	s.txt[name] = append(s.txt[name], value)
	s.serial++
	log.Printf("[dns01] TXT gesetzt: %s (aktive Werte: %d)", name, len(s.txt[name]))
	return nil
}

// RemoveTXT removes only the exact TXT value for fqdn, leaving other concurrent values intact.
func (s *Server) RemoveTXT(fqdn, value string) {
	name := dns.Fqdn(strings.ToLower(fqdn))
	s.mu.Lock()
	defer s.mu.Unlock()
	vals := s.txt[name]
	if len(vals) == 0 {
		return
	}
	out := vals[:0]
	for _, v := range vals {
		if v != value {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		delete(s.txt, name)
	} else {
		s.txt[name] = out
	}
	s.serial++
	log.Printf("[dns01] TXT entfernt: %s (verbleibend: %d)", name, len(out))
}

// LookupTXT returns a copy of currently published TXT values for fqdn.
func (s *Server) LookupTXT(fqdn string) []string {
	name := dns.Fqdn(strings.ToLower(fqdn))
	s.mu.RLock()
	defer s.mu.RUnlock()
	vals := s.txt[name]
	if len(vals) == 0 {
		return nil
	}
	cp := make([]string, len(vals))
	copy(cp, vals)
	return cp
}

// ServeDNS implements dns.Handler for authoritative DNS-01 responses.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true
	resp.RecursionAvailable = false

	if len(r.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}

	q := r.Question[0]
	qname := q.Name // Preserve original case for 0x20 DNS queries (used by Let's Encrypt).
	lower := strings.ToLower(qname)

	if q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY {
		resp.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(resp)
		return
	}

	if !dns.IsSubDomain(s.zone, lower) {
		resp.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(resp)
		return
	}

	s.mu.RLock()
	serial := s.serial
	txtVals := append([]string(nil), s.txt[lower]...)
	s.mu.RUnlock()

	soa := s.soaRR(serial)

	// Zone apex queries
	if lower == s.zone {
		switch q.Qtype {
		case dns.TypeSOA:
			resp.Answer = append(resp.Answer, soa)
		case dns.TypeNS:
			resp.Answer = append(resp.Answer, s.nsRR(qname))
		case dns.TypeTXT:
			if len(txtVals) > 0 {
				for _, v := range txtVals {
					resp.Answer = append(resp.Answer, txtRR(qname, v))
				}
			} else {
				resp.Ns = append(resp.Ns, soa)
			}
		case dns.TypeA:
			if s.nsIP != nil && s.nsIP.To4() != nil && lower == s.nsHost {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   s.nsIP.To4(),
				})
			} else {
				resp.Ns = append(resp.Ns, soa)
			}
		default:
			// NODATA for apex
			resp.Ns = append(resp.Ns, soa)
		}
		_ = w.WriteMsg(resp)
		return
	}

	// Optional A/AAAA for nsHost if it lives inside the delegated zone
	if lower == s.nsHost && s.nsIP != nil {
		if q.Qtype == dns.TypeA && s.nsIP.To4() != nil {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   s.nsIP.To4(),
			})
			_ = w.WriteMsg(resp)
			return
		}
		if q.Qtype == dns.TypeAAAA && s.nsIP.To4() == nil {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
				AAAA: s.nsIP,
			})
			_ = w.WriteMsg(resp)
			return
		}
		if q.Qtype != dns.TypeTXT {
			resp.Ns = append(resp.Ns, soa)
			_ = w.WriteMsg(resp)
			return
		}
	}

	// Challenge label queries
	if len(txtVals) > 0 {
		if q.Qtype == dns.TypeTXT || q.Qtype == dns.TypeANY {
			log.Printf("[dns01] TXT-Abfrage beantwortet: %s von %s (%d Wert(e))", lower, w.RemoteAddr(), len(txtVals))
			for _, v := range txtVals {
				resp.Answer = append(resp.Answer, txtRR(qname, v))
			}
		} else {
			// Name exists, requested type does not -> NODATA
			resp.Ns = append(resp.Ns, soa)
		}
		_ = w.WriteMsg(resp)
		return
	}

	// Unknown label inside zone -> NXDOMAIN with SOA
	resp.Rcode = dns.RcodeNameError
	resp.Ns = append(resp.Ns, soa)
	_ = w.WriteMsg(resp)
}

func (s *Server) soaRR(serial uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: s.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      s.nsHost,
		Mbox:    s.soaEmail,
		Serial:  serial,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  10,
	}
}

func (s *Server) nsRR(name string) *dns.NS {
	return &dns.NS{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
		Ns:  s.nsHost,
	}
}

func txtRR(name, val string) *dns.TXT {
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 10},
		Txt: []string{val},
	}
}

// Start launches both UDP and TCP DNS listeners on addr.
func (s *Server) Start(addr string) error {
	mux := dns.NewServeMux()
	mux.Handle(".", s)

	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", addr, err)
	}
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen tcp %s: %w", addr, err)
	}

	s.udpServer = &dns.Server{PacketConn: udpConn, Handler: mux}
	s.tcpServer = &dns.Server{Listener: tcpLn, Handler: mux}

	go func() { _ = s.udpServer.ActivateAndServe() }()
	go func() { _ = s.tcpServer.ActivateAndServe() }()
	return nil
}

// Shutdown stops both UDP and TCP DNS listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	var firstErr error
	if s.udpServer != nil {
		if err := s.udpServer.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.tcpServer != nil {
		if err := s.tcpServer.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
