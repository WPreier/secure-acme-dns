// SPDX-License-Identifier: Apache-2.0

// Package protocol holds the two closed contracts. Only Request and Result
// cross the local webhook; Submission and Delivery are private to mTLS.
package protocol

import (
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const MaxRequest = 4096

var (
	profileID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	uuid      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	utc       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

func NewID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func ValidID(id string) bool { return uuid.MatchString(id) }

type Request struct {
	Version int    `json:"protocol_version"`
	Profile string `json:"profile_id"`
	ID      string `json:"order_id"`
	At      string `json:"requested_at"`
}

func (r Request) Valid() bool {
	_, err := time.Parse(time.RFC3339Nano, r.At)
	return r.Version == 1 && profileID.MatchString(r.Profile) && ValidID(r.ID) &&
		utc.MatchString(r.At) && err == nil
}

func (r Request) Fresh(now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, r.At)
	return err == nil && !now.IsZero() && now.Sub(at).Abs() <= 90*time.Second
}

type Submission struct {
	Request   Request `json:"request"`
	Caller    uint32  `json:"caller_uid"`
	Epoch     int     `json:"policy_epoch"`
	Reference string  `json:"reference"`
	CSR       []byte  `json:"csr"`
}

type Result struct {
	Reference string `json:"reference,omitempty"`
	State     string `json:"state,omitempty"`
	Updated   string `json:"updated_at,omitempty"`
	Error     string `json:"error_code,omitempty"`
}

// Only explicitly allowed status codes and opaque references may cross
// back to the caller. In particular, never proxy an upstream error string.
func (r Result) Valid() bool {
	if r.Reference != "" && !ValidID(r.Reference) {
		return false
	}
	if r.State == "not_due" {
		return r == (Result{State: "not_due"})
	}
	if r.State == "" {
		if r.Updated != "" {
			return false
		}
		switch r.Error {
		case "UNAVAILABLE":
			return true
		case "INVALID_REQUEST", "UNKNOWN_FIELD", "STALE", "DENIED", "NOT_FOUND", "CONFLICT", "TOO_LARGE", "CONTENT_TYPE", "LIMIT", "INTERNAL":
			return r.Reference == ""
		}
		return false
	}
	if _, err := time.Parse(time.RFC3339Nano, r.Updated); err != nil || !utc.MatchString(r.Updated) || r.Reference == "" {
		return false
	}
	switch r.State {
	case "accepted", "order_pending", "ordered", "publishing", "txt_published", "dns_verified", "confirming",
		"finalizing", "cleanup_pending", "outcome_unknown", "finalized", "activated", "failed":
		return r.Error == ""
	case "activation_failed":
		return r.Error == "ACTIVATION_FAILED"
	}
	return false
}

type Delivery struct {
	Result Result `json:"result"`
	Chain  []byte `json:"chain,omitempty"`
}

type Receipt struct {
	ID        string `json:"order_id"`
	Reference string `json:"reference"`
	Digest    string `json:"leaf_sha256"`
}

func JSONContent(h http.Header) bool {
	if len(h.Values("Content-Type")) != 1 || len(h.Values("Content-Encoding")) != 0 {
		return false
	}
	media, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && media == "application/json" &&
		(len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

func Write(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		status, data = 500, []byte(`{"error_code":"INTERNAL"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if status == 429 {
		w.Header().Set("Retry-After", "5")
	}
	w.WriteHeader(status)
	w.Write(data)
}
