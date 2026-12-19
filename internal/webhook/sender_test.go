// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/WPreier/secure-acme-dns/internal/store"
)

func TestWebhookSendAndHMAC(t *testing.T) {
	secret := "super-secret-key"
	var gotEvent, gotSig string
	var gotBody []byte
	var gotPayload Payload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get("X-Acme-Event")
		gotSig = r.Header.Get("X-Signature-256")
		gotBody, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(gotBody, &gotPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender := NewSender()
	rec := store.DomainRecord{
		ID:            "app1",
		Domain:        "app1.brz.co.at",
		WebhookURL:    srv.URL,
		WebhookSecret: secret,
	}
	if err := sender.Send(context.Background(), rec, "cert.renewed", []byte("CHAIN"), []byte("KEY")); err != nil {
		t.Fatal(err)
	}

	if gotEvent != "cert.renewed" || gotPayload.Domain != "app1.brz.co.at" || gotPayload.FullchainPEM != "CHAIN" || gotPayload.PrivkeyPEM != "KEY" {
		t.Fatalf("unexpected webhook payload: event=%q payload=%+v", gotEvent, gotPayload)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != expectedSig {
		t.Fatalf("HMAC mismatch: got %q, want %q", gotSig, expectedSig)
	}
}
