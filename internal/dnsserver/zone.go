// SPDX-License-Identifier: Apache-2.0

package dnsserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/dnswire"
	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

var ErrDNS = errors.New("DNS evidence unavailable")

// The issuer is the only writer. The DNS process only reads this restricted
// projection, not the order database, account, CSR or host key.
type Zone struct {
	Path    string
	Profile policy.Profile
}

type snapshot struct {
	Target string            `json:"target"`
	Leases map[string]string `json:"leases"`
}

func ValidTXT(s string) bool {
	data, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return len(s) == 43 && err == nil && len(data) == 32
}

func (z Zone) load() (snapshot, error) {
	var s snapshot
	f, err := os.OpenFile(z.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return s, ErrDNS
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		!z.Profile.Valid() || jsonstrict.Read(f, &s, 8192) != nil || s.Target != z.Profile.Target ||
		s.Leases == nil || len(s.Leases) > 32 {
		return s, ErrDNS
	}
	for ref, value := range s.Leases {
		if !protocol.ValidID(ref) || !ValidTXT(value) {
			return s, ErrDNS
		}
	}
	return s, nil
}

func (z Zone) Init() error {
	if _, err := os.Lstat(z.Path); !os.IsNotExist(err) {
		return ErrDNS
	}
	return z.save(snapshot{z.Profile.Target, map[string]string{}})
}

func (z Zone) save(s snapshot) error {
	if !z.Profile.Valid() || len(s.Leases) > 32 {
		return ErrDNS
	}
	b, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		return ErrDNS
	}
	return store.Atomic(z.Path, b)
}

// Set is idempotent, including after an unconfirmed write. An owner can
// release only its original value; equal values survive until the last owner.
func (z Zone) Set(ref, value string, present bool) error {
	if !protocol.ValidID(ref) || !ValidTXT(value) {
		return ErrDNS
	}
	s, err := z.load()
	if err != nil {
		return err
	}
	if prev, ok := s.Leases[ref]; ok && prev != value {
		return ErrDNS
	}
	if present {
		s.Leases[ref] = value
	} else {
		delete(s.Leases, ref)
	}
	return z.save(s)
}

func (z Zone) values() ([]string, error) {
	s, err := z.load()
	if err != nil {
		return nil, err
	}
	var values []string
	for _, v := range s.Leases {
		values = append(values, v)
	}
	slices.Sort(values)
	return slices.Compact(values), nil
}

func localResolver(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) && ap.Port() > 1023
}

// CheckCAA only accepts the one uncompressed authoritative CAA answer
// emitted by our fixture (ID, question, TTL and single issue value included).
// It is intentionally not a general Internet CAA tree walk.
func (z Zone) CheckCAA(ctx context.Context, addr string) error {
	if !z.Profile.Valid() || !localResolver(addr) {
		return ErrDNS
	}
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp4", addr)
	if err != nil {
		return ErrDNS
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	q := dnswire.CAAQuery(z.Profile)
	if _, err := conn.Write(q); err != nil {
		return ErrDNS
	}
	var reply [512]byte
	n, err := conn.Read(reply[:])
	if err != nil || !bytes.Equal(reply[:n], dnswire.Answer(q, false, z.Profile, nil, true)) {
		return ErrDNS
	}
	return nil
}

// Check observes both the exact CNAME binding and the TXT over the wire.
// Never fall back to the machine's resolver, even after truncation.
func (z Zone) Check(ctx context.Context, addr, value string) error {
	if !ValidTXT(value) || !z.Profile.Valid() || !localResolver(addr) {
		return ErrDNS
	}
	r := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for {
		target, err := r.LookupCNAME(ctx, z.Profile.Challenge())
		if err == nil && target != z.Profile.Target {
			return ErrDNS
		}
		if err == nil {
			direct, err1 := r.LookupTXT(ctx, z.Profile.Target)
			alias, err2 := r.LookupTXT(ctx, z.Profile.Challenge())
			if err1 == nil && err2 == nil && slices.Contains(direct, value) && slices.Contains(alias, value) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ErrDNS
		case <-time.After(time.Second): // respect the lab's negative SOA TTL
		}
	}
}
