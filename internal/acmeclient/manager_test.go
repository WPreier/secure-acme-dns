// SPDX-License-Identifier: Apache-2.0

package acmeclient

import (
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/store"
)

func TestChallengeRecordName(t *testing.T) {
	cases := map[string]string{
		"app1.brz.co.at":     "_acme-challenge.app1.brz.co.at.",
		"*.app1.brz.co.at":   "_acme-challenge.app1.brz.co.at.",
		"APP1.BRZ.CO.AT.":    "_acme-challenge.app1.brz.co.at.",
	}
	for in, want := range cases {
		if got := ChallengeRecordName(in); got != want {
			t.Errorf("ChallengeRecordName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNeedsRenewal(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// No cert yet -> must renew
	if !NeedsRenewal(store.DomainRecord{}, now, 30) {
		t.Fatal("expected renewal when NotAfter is zero")
	}

	// 90-day cert with 45 days remaining -> not due
	rec90 := store.DomainRecord{
		NotBefore: now.Add(-45 * 24 * time.Hour),
		NotAfter:  now.Add(45 * 24 * time.Hour),
	}
	if NeedsRenewal(rec90, now, 30) {
		t.Fatal("expected 90d cert with 45d left not to need renewal")
	}

	// 90-day cert with 29 days remaining -> due
	rec90Due := store.DomainRecord{
		NotBefore: now.Add(-61 * 24 * time.Hour),
		NotAfter:  now.Add(29 * 24 * time.Hour),
	}
	if !NeedsRenewal(rec90Due, now, 30) {
		t.Fatal("expected 90d cert with 29d left to need renewal")
	}

	// Short 6-day cert with 3 days remaining (L/3 = 2d) -> not due yet
	recShort := store.DomainRecord{
		NotBefore: now.Add(-3 * 24 * time.Hour),
		NotAfter:  now.Add(3 * 24 * time.Hour),
	}
	if NeedsRenewal(recShort, now, 30) {
		t.Fatal("expected 6d cert with 3d left not to renew before L/3")
	}

	// Short 6-day cert with 1 day remaining -> due
	recShortDue := store.DomainRecord{
		NotBefore: now.Add(-5 * 24 * time.Hour),
		NotAfter:  now.Add(1 * 24 * time.Hour),
	}
	if !NeedsRenewal(recShortDue, now, 30) {
		t.Fatal("expected 6d cert with 1d left to need renewal")
	}
}
