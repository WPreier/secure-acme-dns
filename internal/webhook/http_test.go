// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

type testIssuer struct {
	sub   protocol.Submission
	calls atomic.Int32
	down  bool
}

func (i *testIssuer) Submit(_ context.Context, sub protocol.Submission) (protocol.Result, int) {
	i.calls.Add(1)
	i.sub = sub
	if i.down {
		return protocol.Unavailable("")
	}
	return protocol.Result{Reference: sub.Reference, State: "accepted", Updated: sub.Request.At}, 202
}
func (i *testIssuer) Lookup(context.Context, string) (protocol.Delivery, int) {
	return protocol.Delivery{Result: protocol.Result{Reference: i.sub.Reference, State: "accepted", Updated: i.sub.Request.At}}, 200
}
func (i *testIssuer) Activate(context.Context, protocol.Receipt) (protocol.Result, int) {
	panic("unexpected activation")
}

func unixFixture(t *testing.T, uid uint32) (*Agent, *testIssuer, *http.Client) {
	t.Helper()
	dir, err := os.MkdirTemp("", "acme-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "webhook.sock")
	p, err := policy.Lab("nginx", uid)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := store.Init(state, Initial(p)); err != nil {
		t.Fatal(err)
	}
	db, err := Open(state, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	issuer := new(testIssuer)
	a := &Agent{Profile: p, Current: func() bool { return true }, Now: time.Now, DB: db, Issuer: issuer}
	srv := a.Server(nil)
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0660 {
		t.Fatal("socket permissions")
	}
	t.Cleanup(func() { srv.Close() })
	go srv.Serve(ln)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	return a, issuer, client
}

func call(t *testing.T, c *http.Client, path, body, contentType string, want int) protocol.Result {
	t.Helper()
	method := "POST"
	if body == "" {
		method = "GET"
	}
	req, err := http.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Forwarded-User", "1000")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	var out protocol.Result
	if err != nil || res.StatusCode != want || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
		!protocol.JSONContent(res.Header) || jsonstrict.Decode(data, &out, 1024) != nil || !out.Valid() ||
		bytes.Contains(data, []byte("sensitive-marker")) {
		t.Fatalf("got HTTP %d, expected %d with closed result", res.StatusCode, want)
	}
	if want == 429 && res.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	return out
}

func TestKernelUIDRequired(t *testing.T) {
	_, issuer, c := unixFixture(t, uint32(os.Geteuid()+1))
	call(t, c, "/v1/renew", "{}", "application/json", 403)
	for _, path := range []string{"/v1/orders/" + protocol.NewID(), "/v1/cra-status", "/v1/cra-sbom", "/v1/cra-vex"} {
		call(t, c, path, "", "application/json", 403)
	}
	if issuer.calls.Load() != 0 {
		t.Fatal("unexpected issuer activity")
	}
}

func TestSupervisorSocketCanBeReusedButNotSubstituted(t *testing.T) {
	dir, err := os.MkdirTemp("", "acme-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, Socket)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	f, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for range 2 {
		child, err := Adopt(path, f)
		if err != nil {
			t.Fatal(err)
		}
		child.Close()
	}
	if _, err := Adopt(filepath.Join(dir, "other.sock"), f); err == nil {
		t.Fatal("foreign socket")
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := Adopt(path, f); err == nil {
		t.Fatal("world-writable socket")
	}
	if _, err := Client(path); err == nil {
		t.Fatal("unsafe client connection")
	}
}

func TestWebhookContract(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("lab deliberately rejects root")
	}
	a, issuer, c := unixFixture(t, uint32(os.Geteuid()))
	now := time.Now().UTC().Truncate(time.Second)
	a.Now = func() time.Time { return now }
	r := protocol.Request{Version: 1, Profile: a.Profile.ID, ID: protocol.NewID(), At: now.Add(-90 * time.Second).Format(time.RFC3339)}
	data, _ := json.Marshal(r)
	good := string(data)
	const media = "application/json"
	const renew = "/v1/renew"
	for _, tc := range []struct {
		body, media string
		want        int
	}{
		{good, "text/plain", 415}, {good, media + "; charset=utf-16", 415},
		{strings.Repeat(" ", 4097), media, 413}, {good + "{}", media, 400},
		{strings.Replace(good, "profile_id", "Profile_id", 1), media, 400},
		{`{"domain":"sensitive-marker",` + good[1:], media, 400},
		{`{"profile_id":"other",` + good[1:], media, 400},
		{`{"force_reason":null,` + good[1:], media, 400},
		{strings.Replace(good, a.Profile.ID, "web-apache", 1), media, 403},
		{strings.Replace(good, r.At, now.Add(91*time.Second).Format(time.RFC3339), 1), media, 400},
	} {
		call(t, c, renew, tc.body, tc.media, tc.want)
	}
	if issuer.calls.Load() != 0 {
		t.Fatal("invalid input forwarded")
	}
	a.Now = func() time.Time { return time.Time{} }
	call(t, c, renew, good, media, 503)
	a.Now = func() time.Time { return now }
	issuer.down = true
	lost := call(t, c, renew, good, media, 503)
	if !protocol.ValidID(lost.Reference) {
		t.Fatal("no reconciliation reference")
	}
	first := issuer.sub
	issuer.down = false
	got := call(t, c, renew, good, media+"; charset=utf-8", 202)
	if !bytes.Equal(first.CSR, issuer.sub.CSR) || got.Reference != lost.Reference {
		t.Fatal("new key after lost acknowledgement")
	}
	if _, err := identity.VerifyCSR(issuer.sub.CSR, a.Profile.DNSName()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if result, code := a.renew(t.Context(), r, identity.Fingerprint(data)); code != 202 || result.Reference != got.Reference {
				t.Error("duplicate request")
			}
		})
	}
	wg.Wait()
	if issuer.calls.Load() != 2 {
		t.Fatal("duplicate submission")
	}
	call(t, c, renew, good+" ", media, 409)
	call(t, c, renew, strings.Replace(good, r.ID, protocol.NewID(), 1), media, 429)
	a.Now = func() time.Time { return now.Add(time.Second) }
	call(t, c, renew, good, media, 400)
	call(t, c, "/v1/orders/"+r.ID, "", media, 200)
	call(t, c, "/v1/orders/"+protocol.NewID(), "", media, 404)
	a.Current = func() bool { return false }
	call(t, c, "/v1/orders/"+r.ID, "", media, 403)
}
