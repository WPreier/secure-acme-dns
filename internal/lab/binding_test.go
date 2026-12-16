// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"path/filepath"
	"testing"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/issuer"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

func TestReopenNeedsSameCAAccountAndAgent(t *testing.T) {
	p, _ := policy.Lab("sedat", 1000)
	dir := filepath.Join(t.TempDir(), "issuer")
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	ca, agent := []byte("fixture CA"), []byte("fixture pin")
	id, err := bindingID(key, ca, agent)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(dir, issuer.Initial(p, id)); err != nil {
		t.Fatal(err)
	}
	differentCA, _ := bindingID(key, []byte("another CA"), agent)
	differentAgent, _ := bindingID(key, ca, []byte("another pin"))
	differentAccount, _ := bindingID(other, ca, agent)
	for _, wrong := range []string{differentCA, differentAgent, differentAccount} {
		if _, err := issuer.Open(dir, p, wrong); err == nil {
			t.Fatal("identity changed during restart")
		}
	}
	db, err := issuer.Open(dir, p, id)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
}
