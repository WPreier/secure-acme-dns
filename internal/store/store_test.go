// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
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
	s.commit = func(string, envelope) error { return syscall.ENOSPC }
	if s.Update(func(c *counter) error { c.N++; return nil }) == nil {
		t.Fatal("unconfirmed write accepted")
	}
	if _, err := s.Read(); err == nil {
		t.Fatal("uncertain store still usable")
	}
	s.Close()
	s, err = Open(dir, valid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Read(); err != nil || got.N != 20 {
		t.Fatal("ENOSPC lost previous state")
	}
	s.Close()
	if err := os.WriteFile(path, []byte(`{"version":1,"digest":"wrong","data":"e30="}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, valid); err == nil || Init(dir, counter{}) == nil {
		t.Fatal("corruption ignored")
	}
}

func TestLiveSnapshotLoss(t *testing.T) {
	for _, mode := range []string{"missing", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "orders")
			if err := Init(dir, counter{}); err != nil {
				t.Fatal(err)
			}
			s, err := Open(dir, func(c counter) bool { return c.N >= 0 })
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			old, err := os.ReadFile(s.path)
			if err != nil {
				t.Fatal(err)
			}
			change := func(c *counter) error { c.N++; return nil }
			if err := s.Update(change); err != nil {
				t.Fatal(err)
			}
			if mode == "rollback" {
				err = Atomic(s.path, old)
			} else {
				err = os.Remove(s.path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.Update(change) == nil {
				t.Fatal("writable after state loss")
			}
		})
	}
}
