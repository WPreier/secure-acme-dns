// SPDX-License-Identifier: Apache-2.0

package dnsserver

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net"
	"os"
	"slices"
	"time"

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
	f, err := os.Open(z.Path)
	if err != nil {
		return s, ErrDNS
	}
	defer f.Close()
	if jsonstrict.Read(f, &s, 8192) != nil || s.Target != z.Profile.Target ||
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

// Check observes both the exact CNAME binding and the TXT over the wire.
// Never fall back to the machine's resolver, even after truncation.
func (z Zone) Check(ctx context.Context, addr, value string) error {
	if !ValidTXT(value) {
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
