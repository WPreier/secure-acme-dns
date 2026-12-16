// SPDX-License-Identifier: Apache-2.0

// Package dnswire is a deliberately small authoritative responder for the
// synthetic parent and challenge names. It never forwards a query.
package dnswire

import (
	"crypto/rand"
	"encoding/binary"
	"strings"

	"github.com/WPreier/secure-acme-dns/internal/policy"
)

const (
	zone   = "lab.test."
	ns     = "ns.lab.test."
	ttl    = 1 // seconds, also used for negative lab responses
	a      = 1
	nsType = 2
	cname  = 5
	soa    = 6
	txt    = 16
	opt    = 41
	caa    = 257
)

var wire = binary.BigEndian

func name(s string) []byte {
	var out []byte
	for label := range strings.SplitSeq(s, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return out
}

type question struct {
	name  string
	kind  uint16
	end   int
	edns  bool
	limit int
}

// A single question cannot legally point to a prior name. Do not follow
// compression pointers or echo arbitrary additional records.
func parse(b []byte) (question, bool) {
	var q question
	// AD in a query signals client support (RFC 6840 §5.7). This
	// unsigned authority accepts it but never sets AD in an answer.
	const queryFlags = 0x0100 | 0x0020 | 0x0010 // RD, AD, CD
	if len(b) < 17 || len(b) > 4096 || wire.Uint16(b[2:])&^queryFlags != 0 ||
		wire.Uint16(b[4:]) != 1 || wire.Uint32(b[6:]) != 0 || wire.Uint16(b[10:]) > 1 {
		return q, false
	}
	i := 12
	var host strings.Builder
	for {
		if i >= len(b) || i-12 >= 255 {
			return q, false
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) {
			return q, false
		}
		for _, c := range b[i : i+n] {
			switch {
			case c >= 'A' && c <= 'Z':
				c += 'a' - 'A'
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return q, false
			}
			host.WriteByte(c)
		}
		host.WriteByte('.')
		i += n
	}
	if len(b)-i < 4 || wire.Uint16(b[i+2:]) != 1 {
		return q, false
	}
	q = question{name: host.String(), kind: wire.Uint16(b[i:]), end: i + 4, limit: 512}
	tail := b[q.end:]
	if b[11] == 1 {
		if len(tail) < 11 || tail[0] != 0 || wire.Uint16(tail[1:]) != opt ||
			tail[5] != 0 || tail[6] != 0 || int(wire.Uint16(tail[9:])) != len(tail)-11 {
			return q, false
		}
		q.edns = true
		q.limit = min(1232, max(512, int(wire.Uint16(tail[3:]))))
		tail = tail[11:]
		for len(tail) > 0 {
			if len(tail) < 4 {
				return q, false
			}
			n := int(wire.Uint16(tail[2:]))
			if n+4 > len(tail) {
				return q, false
			}
			tail = tail[4+n:]
		}
	}
	return q, len(tail) == 0
}

func soaData() []byte {
	d := append(name(ns), name("hostmaster.lab.test.")...)
	for _, n := range []uint32{1, 60, 15, 300, ttl} {
		d = wire.AppendUint32(d, n)
	}
	return d
}

// CAAQuery asks the lab authority directly, without requesting recursion.
func CAAQuery(p policy.Profile) []byte {
	b := make([]byte, 12)
	rand.Read(b[:2])
	b[5] = 1
	b = append(b, name(p.Name)...)
	b = wire.AppendUint16(b, caa)
	return wire.AppendUint16(b, 1)
}

// Answer returns nil for malformed or unsupported requests, REFUSED out of
// zone, and SERVFAIL for an unavailable snapshot. No recursion, even with RD.
func Answer(packet []byte, tcp bool, profile policy.Profile, values []string, available bool) []byte {
	q, ok := parse(packet)
	if !ok {
		return nil
	}
	out := append([]byte(nil), packet[:q.end]...)
	out[2] = 0x80 | (out[2] & 1)
	out[3], out[11] = 0, 0
	if q.name != zone && !strings.HasSuffix(q.name, "."+zone) {
		out[3] = 5
		return out
	}
	if !available || !profile.Valid() || len(values) > 32 {
		out[3] = 2
		return out
	}
	out[2] |= 0x04
	add := func(owner string, kind uint16, data []byte, section int) {
		out = append(out, name(owner)...)
		out = wire.AppendUint16(out, kind)
		out = wire.AppendUint16(out, 1)
		out = wire.AppendUint32(out, ttl)
		out = wire.AppendUint16(out, uint16(len(data)))
		out = append(out, data...)
		out[section]++
	}
	target := profile.Target
	switch q.name {
	case zone:
		switch q.kind {
		case soa:
			add(zone, soa, soaData(), 7)
		case nsType:
			add(zone, nsType, name(ns), 7)
			add(ns, a, []byte{127, 0, 0, 1}, 11)
		}
	case ns, profile.Name:
		if q.kind == a {
			add(q.name, a, []byte{127, 0, 0, 1}, 7)
		} else if q.kind == caa && q.name == profile.Name {
			add(q.name, caa, append([]byte{0, 5}, "issue"+policy.CAAName...), 7)
		}
	case profile.Challenge(), target:
		if q.name != target {
			add(q.name, cname, name(target), 7)
		}
		if q.kind == txt {
			for _, v := range values {
				if len(v) != 43 {
					return nil
				}
				add(target, txt, append([]byte{43}, v...), 7)
			}
		}
	case "auth.lab.test.": // empty non-terminal
	default:
		out[3] = 3
	}
	if out[7] == 0 || (q.name == profile.Challenge() && q.kind == txt && len(values) == 0) {
		add(zone, soa, soaData(), 9)
	}
	if q.edns {
		out = append(out, 0, 0, opt, 4, 208, 0, 0, 0, 0, 0, 0)
		out[11]++
	}
	if !tcp && len(out) > q.limit {
		out = out[:q.end]
		out[2] |= 0x02
		clear(out[6:12])
	}
	return out
}
