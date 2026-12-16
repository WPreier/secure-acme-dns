// SPDX-License-Identifier: Apache-2.0

// Package consumer owns one foreground TLS fixture, never a system service.
// Only a successful config test, reload and fresh SNI probe commit a generation.
package consumer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

const (
	keyFile   = "privkey.pem"
	chainFile = "fullchain.pem"
)

var (
	ErrActivation = errors.New("TLS activation failed")
	ErrRollback   = errors.New("no verified fallback; TLS fixture stopped")
)

type driver interface {
	apply(context.Context, tls.Certificate) error
	healthy(context.Context, tls.Certificate) bool
	close()
}

type Adapter struct {
	dir     string
	p       policy.Profile
	roots   *x509.CertPool
	now     func() time.Time
	current func() bool
	process driver
}

type generation struct {
	id         string
	key, chain []byte
	pair       tls.Certificate
}

// Init is only for a newly created lab. The "active" marker always identifies
// the last live-verified generation, never a candidate being written.
func Init(dir string, p policy.Profile) error {
	if !p.Valid() {
		return policy.ErrPolicy
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if p.Consumer == "sedat" {
		live := filepath.Join(dir, "live")
		if err := os.Mkdir(live, 0700); err != nil {
			return err
		}
		for _, name := range []string{keyFile, chainFile} {
			if err := store.Atomic(filepath.Join(live, name), nil); err != nil {
				return err
			}
		}
	}
	return store.Atomic(filepath.Join(dir, "active"), []byte("none"))
}

func Open(ctx context.Context, dir string, p policy.Profile, roots *x509.CertPool, now func() time.Time, current func() bool) (*Adapter, error) {
	if !p.Valid() || !store.PrivateDir(dir) || roots == nil || !current() || now().IsZero() {
		return nil, policy.ErrPolicy
	}
	proc, err := newProcess(dir, p, roots)
	if err != nil {
		return nil, err
	}
	a := &Adapter{dir: dir, p: p, roots: roots, now: now, current: current, process: proc}
	// Repair a partially switched symlink or in-place pair from the last
	// committed generation before starting a listener after a restart.
	prev, err := a.previous()
	if err != nil || (prev != nil && a.install(ctx, prev) != nil) {
		a.Close()
		return nil, ErrRollback
	}
	return a, nil
}

func (a *Adapter) Close() { a.process.close() }

func (a *Adapter) verify(key, chain []byte, previous bool) (*generation, error) {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || pair.Leaf == nil {
		return nil, identity.ErrCertificate
	}
	priv, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, identity.ErrCertificate
	}
	now := a.now()
	if previous && !now.Before(pair.Leaf.NotAfter) {
		// Verify provenance, but do not allow an expired generation to
		// become a fallback or to prevent installation of a new one.
		now = pair.Leaf.NotBefore
	}
	leaf, err := identity.VerifyChain(chain, a.roots, &priv.PublicKey, a.p.DNSName(), now)
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	return &generation{identity.Fingerprint(leaf.Raw), key, chain, pair}, nil
}

func (a *Adapter) previous() (*generation, error) {
	raw, err := os.ReadFile(filepath.Join(a.dir, "active"))
	if err != nil {
		return nil, err
	}
	id := string(raw)
	if id == "none" {
		return nil, nil
	}
	if _, err := hex.DecodeString(id); err != nil || len(id) != 64 {
		return nil, store.ErrState
	}
	dir := filepath.Join(a.dir, id)
	if !store.PrivateDir(dir) {
		return nil, store.ErrState
	}
	key, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	chain, err := os.ReadFile(filepath.Join(dir, chainFile))
	if err != nil {
		return nil, err
	}
	prev, err := a.verify(key, chain, true)
	if err != nil || prev.id != id {
		return nil, store.ErrState
	}
	if !a.now().Before(prev.pair.Leaf.NotAfter) {
		return nil, nil
	}
	return prev, nil
}

func (a *Adapter) stage(g *generation) error {
	dest := filepath.Join(a.dir, g.id)
	if store.PrivateDir(dest) {
		// Recovery after a crash between staging and committing.
		key, kerr := os.ReadFile(filepath.Join(dest, keyFile))
		chain, cerr := os.ReadFile(filepath.Join(dest, chainFile))
		if kerr != nil || cerr != nil || !bytes.Equal(key, g.key) || !bytes.Equal(chain, g.chain) {
			return store.ErrState
		}
		return nil
	}
	tmp, err := os.MkdirTemp(a.dir, "stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := store.Atomic(filepath.Join(tmp, keyFile), g.key); err != nil {
		return err
	}
	if err := store.Atomic(filepath.Join(tmp, chainFile), g.chain); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return syncDir(a.dir)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// SeDat's Landlock rules are bound to the two original inodes. Check both
// descriptors before truncating either file. Never follow a link or recreate
// a missing file implicitly. The durable generation is the backup.
func writeInPlace(dir string, g *generation) error {
	if !store.PrivateDir(dir) {
		return store.ErrState
	}
	var files [2]*os.File
	for i, name := range []string{keyFile, chainFile} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return store.ErrState
		}
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
			return store.ErrState
		}
		files[i] = f
	}
	for i, data := range [][]byte{g.key, g.chain} {
		f := files[i]
		if err := f.Truncate(0); err != nil {
			return err
		}
		if n, err := f.Write(data); err != nil || n != len(data) {
			return io.ErrShortWrite
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (a *Adapter) install(ctx context.Context, g *generation) error {
	now := a.now()
	if !a.current() || now.IsZero() || now.Before(g.pair.Leaf.NotBefore) || !now.Before(g.pair.Leaf.NotAfter) {
		return policy.ErrPolicy
	}
	live := filepath.Join(a.dir, "live")
	if a.p.Consumer == "sedat" {
		if err := writeInPlace(live, g); err != nil {
			return err
		}
	} else {
		tmp, err := os.MkdirTemp(a.dir, "link-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		link := filepath.Join(tmp, "next")
		if err := os.Symlink(g.id, link); err != nil {
			return err
		}
		if err := os.Rename(link, live); err != nil {
			return err
		}
		if err := syncDir(a.dir); err != nil {
			return err
		}
	}
	return a.process.apply(ctx, g.pair)
}

func (a *Adapter) Activate(ctx context.Context, key, chain []byte) (*x509.Certificate, error) {
	if !a.current() {
		return nil, policy.ErrPolicy
	}
	g, err := a.verify(key, chain, false)
	if err != nil {
		return nil, err
	}
	prev, err := a.previous()
	if err != nil {
		a.Close()
		return nil, ErrRollback
	}
	if prev != nil && prev.id == g.id && a.process.healthy(ctx, g.pair) {
		return g.pair.Leaf, nil
	}
	if err := a.stage(g); err != nil {
		return nil, err
	}
	if err := a.install(ctx, g); err != nil {
		if prev != nil && a.install(ctx, prev) == nil {
			return nil, ErrActivation
		}
		a.Close()
		return nil, ErrRollback
	}
	if err := store.Atomic(filepath.Join(a.dir, "active"), []byte(g.id)); err != nil {
		// A directory fsync error is ambiguous: do not acknowledge or try
		// to guess which generation would survive a crash.
		a.Close()
		return nil, ErrRollback
	}
	return g.pair.Leaf, nil
}
