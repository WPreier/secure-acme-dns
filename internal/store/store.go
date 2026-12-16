// SPDX-License-Identifier: Apache-2.0

// Package store implements a bounded, single-writer snapshot on a local Linux
// filesystem. A checksum detects corruption, not a malicious rollback.
package store

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"golang.org/x/sys/unix"
)

const maxSize = 2 << 20

var ErrState = errors.New("state unavailable")

// Atomic replaces a file only after its entire content has reached disk.
// Callers must treat a failed directory sync as an uncertain outcome.
func Atomic(path string, data []byte) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func PrivateDir(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && fi.Mode().Perm() == 0700 &&
		fi.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

type envelope struct {
	Version int    `json:"version"`
	Digest  string `json:"digest"`
	Data    []byte `json:"data"`
}

func encode[T any](v T) (envelope, error) {
	data, err := json.Marshal(v, json.Deterministic(true))
	if err != nil || len(data) > maxSize {
		return envelope{}, ErrState
	}
	return envelope{1, fmt.Sprintf("%x", sha256.Sum256(data)), data}, nil
}

func persist(path string, e envelope) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return Atomic(path, data)
}

// Init is a separate bootstrap operation. Open never creates a missing state.
func Init[T any](dir string, initial T) error {
	e, err := encode(initial)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := persist(filepath.Join(dir, "state.json"), e); err != nil {
		return err
	}
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

type Store[T any] struct {
	mu       sync.Mutex
	lock     *os.File
	path     string
	digest   string
	commit   func(string, envelope) error
	validate func(T) bool
	broken   bool
}

func Open[T any](dir string, validate func(T) bool) (*Store[T], error) {
	if !PrivateDir(dir) {
		return nil, ErrState
	}
	// Lock the directory inode: state.json itself is replaced on every change.
	lock, err := os.Open(dir)
	if err != nil {
		return nil, ErrState
	}
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		lock.Close()
		return nil, ErrState
	}
	s := &Store[T]{lock: lock, path: filepath.Join(dir, "state.json"), validate: validate, commit: persist}
	v, err := s.Read()
	if err != nil || !validate(v) {
		lock.Close()
		return nil, ErrState
	}
	return s, nil
}

func (s *Store[T]) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = true
	return s.lock.Close()
}

func (s *Store[T]) read() (T, error) {
	var v T
	if s.broken {
		return v, ErrState
	}
	// A missing, replaced or rolled-back snapshot must not silently become
	// writable from an old in-memory copy. This detects changes during this
	// writer's lifetime, not rollback of the whole workspace before startup.
	f, err := os.OpenFile(s.path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		s.broken = true
		return v, ErrState
	}
	defer f.Close()
	fi, err := f.Stat()
	var e envelope
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 ||
		fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || fi.Sys().(*syscall.Stat_t).Nlink != 1 ||
		jsonstrict.Read(f, &e, maxSize*2) != nil || e.Version != 1 ||
		fmt.Sprintf("%x", sha256.Sum256(e.Data)) != e.Digest || (s.digest != "" && s.digest != e.Digest) ||
		jsonstrict.Decode(e.Data, &v, maxSize) != nil {
		s.broken = true
		return v, ErrState
	}
	s.digest = e.Digest
	return v, nil
}

func (s *Store[T]) Read() (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// Update hands the callback a private copy and commits only on success. Never
// hold this lock across network calls. After an ambiguous write, stop writing.
func (s *Store[T]) Update(change func(*T) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.read()
	if err != nil {
		return err
	}
	if err := change(&v); err != nil {
		return err
	}
	if !s.validate(v) {
		return ErrState
	}
	e, err := encode(v)
	if err != nil {
		return err
	}
	if e.Digest == s.digest {
		return nil
	}
	if s.commit(s.path, e) != nil {
		s.broken = true
		return ErrState
	}
	s.digest = e.Digest
	return nil
}
