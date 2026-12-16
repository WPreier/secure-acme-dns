// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"
)

func TestClosedProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	good, err := Lab("nginx", 1000)
	if err != nil {
		t.Fatal(err)
	}
	save := func(p Profile) {
		b, err := json.Marshal(p)
		if err != nil || os.WriteFile(path, b, 0600) != nil {
			t.Fatal("cannot create fixture")
		}
	}
	save(good)
	if got, err := Load(path); err != nil || got != good {
		t.Fatal("valid profile rejected")
	}
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Environment = "staging" },
		func(p *Profile) { p.Environment = "production" },
		func(p *Profile) { p.Directory = "https://other.test/dir" },
		func(p *Profile) { p.ACMEProfile = "shortlived" },
		func(p *Profile) { p.UID = 0 },
		func(p *Profile) { p.Epoch = 0 },
		func(p *Profile) { p.Host = "foreign.lab.test" },
		func(p *Profile) { p.Name = "*.lab.test." },
		func(p *Profile) { p.Target = "foreign.auth.lab.test." },
		func(p *Profile) { p.Consumer = "custom" },
	} {
		bad := good
		change(&bad)
		save(bad)
		if _, err := Load(path); err == nil {
			t.Fatal("unauthorized profile accepted")
		}
	}
	save(good)
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("writable profile accepted")
	}
}
