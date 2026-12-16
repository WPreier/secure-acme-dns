// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type counter struct{ N int }

func TestExclusiveCommitAndRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "orders")
	valid := func(c counter) bool { return c.N >= 0 }
	if _, err := Open(dir, valid); err == nil {
		t.Fatal("missing state initialized implicitly")
	}
	if err := Init(dir, counter{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, valid); err == nil {
		t.Fatal("second writer")
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := s.Update(func(c *counter) error { c.N++; return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := s.Update(func(c *counter) error { c.N = -1; return nil }); !errors.Is(err, ErrState) {
		t.Fatal("invalid snapshot committed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, valid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Read(); got.N != 20 || err != nil {
		t.Fatal("lost committed state")
	}
	// Inject a failed write without depending on root permissions or disk usage.
	path := s.path
	s.path = filepath.Join(dir, "absent", "state.json")
	if s.Update(func(c *counter) error { c.N++; return nil }) == nil {
		t.Fatal("unconfirmed write accepted")
	}
	if _, err := s.Read(); err == nil {
		t.Fatal("uncertain store still usable")
	}
	s.Close()
	if err := os.WriteFile(path, []byte(`{"version":1,"digest":"wrong","data":"e30="}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, valid); err == nil || Init(dir, counter{}) == nil {
		t.Fatal("corruption ignored")
	}
}
