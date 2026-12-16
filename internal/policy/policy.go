// SPDX-License-Identifier: Apache-2.0

// Package policy deliberately permits one synthetic binding per lab.
package policy

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
)

const (
	AgentName  = "agent.lab.test"
	IssuerName = "issuer.lab.test"
	CAAName    = "pebble.lab.test"
	Directory  = "https://127.0.0.1:14000/dir"
)

var ErrPolicy = errors.New("lab policy rejected")

// Profile is comparable: an epoch alone is not sufficient to bind an order.
type Profile struct {
	Schema      int    `json:"schema_version"`
	Epoch       int    `json:"policy_epoch"`
	Environment string `json:"environment"`
	Directory   string `json:"directory_url"`
	ACMEProfile string `json:"acme_profile"`
	Host        string `json:"host_id"`
	UID         uint32 `json:"allowed_uid"`
	ID          string `json:"profile_id"`
	Consumer    string `json:"consumer_type"`
	Name        string `json:"dns_name"`
	Target      string `json:"dns_target"`
}

func Lab(consumer string, uid uint32) (Profile, error) {
	if uid == 0 || uid == ^uint32(0) {
		return Profile{}, ErrPolicy
	}
	switch consumer {
	case "nginx", "apache", "sedat":
	default:
		return Profile{}, ErrPolicy
	}
	return Profile{
		Schema: 1, Epoch: 1, Environment: "pebble", Directory: Directory,
		ACMEProfile: "classic", Host: AgentName, UID: uid, ID: "web-" + consumer,
		Consumer: consumer, Name: consumer + ".lab.test.", Target: consumer + ".auth.lab.test.",
	}, nil
}

func (p Profile) DNSName() string   { return strings.TrimSuffix(p.Name, ".") }
func (p Profile) Challenge() string { return "_acme-challenge." + p.Name }

func (p Profile) Valid() bool {
	expected, err := Lab(p.Consumer, p.UID)
	return err == nil && p == expected
}

func Load(path string) (Profile, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Profile{}, ErrPolicy
	}
	defer f.Close()
	info, err := f.Stat()
	var p Profile
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		jsonstrict.Read(f, &p, 64<<10) != nil || !p.Valid() {
		return Profile{}, ErrPolicy
	}
	return p, nil
}
